package desktop

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/dns"
	"github.com/gravitl/netclient/functions"
	"github.com/gravitl/netclient/uiapi"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

const (
	// Shorter waits during session restore so login isn't blocked on slow server convergence.
	restoreConnectedTimeout = 4 * time.Second
	restoreIGWTimeout       = 4 * time.Second
	exitReselectAttempts    = 8
	exitReselectInterval    = 300 * time.Millisecond
	// exitPhaseDeadline bounds the whole exit re-select phase in wall-clock time.
	// The attempt counter alone does not: each device API call retries internally,
	// so on a degraded link (which is normal mid-exit-switchover) eight attempts
	// can run for minutes while the GUI sits on "Reconnecting exit node".
	exitPhaseDeadline = 20 * time.Second
)

// prepareDesktopConnect applies desktop-only exit policy before a network is
// marked connected. Enforced auto-exit is only armed here; the nearest pick
// runs after connect. Headless (no session token) does nothing and returns "".
func prepareDesktopConnect(network string) string {
	token := uiapi.SessionAuthToken()
	if token == "" {
		return ""
	}
	if other := uiapi.ActiveExitNetwork(network); other != "" {
		// Another network already has the exit. Join this one without one.
		if err := DropNetworkExitSelection(network, token); err != nil {
			slog.Warn("failed to clear exit so network can connect without one",
				"network", network, "active_exit_network", other, "error", err)
		}
	} else if uiapi.ShouldDeferAutoExitClaim(network) {
		// Installed IGW belongs elsewhere (or multi-net ambiguous). Do not
		// auto-claim here — and do not clear this network's exit: it may be
		// the owner (clearing after select tore down routing).
	} else if err := applyEnforcedAutoExit(network, token); err != nil {
		slog.Warn("auto exit arm on connect failed", "network", network, "error", err)
	}
	return token
}

// rememberDesiredConnection records that this desktop user wants the network
// connected. Headless has no session, so the record is not written.
func rememberDesiredConnection(network string) {
	user, tenant, ok := desktopSessionIdentity()
	if !ok {
		return
	}
	if err := config.RememberDesiredNetwork(user, tenant, network); err != nil {
		slog.Warn("failed to persist desired connection", "network", network, "error", err)
	}
	uiapi.ClearSessionNotice()
}

// forgetDesiredConnection drops the network from this desktop user's desired set.
func forgetDesiredConnection(network string) {
	user, tenant, ok := desktopSessionIdentity()
	if !ok {
		return
	}
	if err := config.ForgetDesiredNetwork(user, tenant, network); err != nil {
		slog.Warn("failed to clear desired connection", "network", network, "error", err)
	}
}

// forgetDesiredNetworkOnLeave drops a left network from desired state without
// logging. Leave already deleted the node; a missing record is not a failure.
func forgetDesiredNetworkOnLeave(network string) {
	user, tenant, ok := desktopSessionIdentity()
	if !ok {
		return
	}
	_ = config.ForgetDesiredNetwork(user, tenant, network)
}

// finishDesktopConnect re-applies desired exit once the mesh is up. Disconnect
// keeps local selection but the server often clears ChangeDefaultGw; without a
// re-PUT here (especially for manual exits) CurrGw can look active while
// traffic is not actually routed. Connect already invokes this on a goroutine
// so the grace wait + latency probes do not block POST /connections.
// Headless passes an empty token.
func finishDesktopConnect(network, token string) {
	if token == "" {
		return
	}
	// Session restore applies exit in its own phase after all networks are
	// marked connected. Per-network finish during restore races the sequential
	// reconnect and can flap an already-restored tunnel.
	if phase := uiapi.GetRestorePhase(); phase != "" {
		slog.Debug("skip finishDesktopConnect during session restore",
			"network", network, "phase", phase)
		return
	}
	// List API skips probes during grace; wait so nearest pick sees real RTT.
	functions.WaitExitOverlayProbeGrace(network)
	applyDesiredExitAfterConnect(network, token)
}

// desktopSessionIdentity returns the desktop session identity and whether
// desired-state should be tracked at all.
//
// Desired state exists only to restore what a desktop user had connected across
// login and reboot. Headless netclient (CLI, container, server install) has no
// UI session, so desired-state mutations are skipped: there is no user to key
// the record under, and nothing ever reads it back. The restore paths already
// gate on IsSessionActive, so gating writes on the same predicate keeps the two
// halves consistent.
func desktopSessionIdentity() (username, tenantID string, ok bool) {
	if !uiapi.IsSessionActive() {
		return "", "", false
	}
	username, tenantID = uiapi.SessionIdentity()
	if strings.TrimSpace(username) == "" {
		return "", "", false
	}
	return username, tenantID, true
}

// skipDesiredRestoreOnce is set before logout/handoff disconnect restarts the
// daemon. ApplyDesiredConnectedFlags must not undo that disconnect: the UI
// session is still active until the HTTP handler clears it.
var skipDesiredRestoreOnce atomic.Bool

func skipNextDesiredRestore() {
	skipDesiredRestoreOnce.Store(true)
}

// sessionReleased latches from logout until the next session is configured.
//
// keepLocallyConnected only applies its desired-state filter while a session is
// active, so once logout clears the session that guard disappears: a peer update
// captured before the disconnect revives Connected=true for everything, the
// iface keeps its peers, and the tunnel stays up after logout. Desired state
// cannot arbitrate here either — logout deliberately snapshots the networks so
// the next login can restore them.
var sessionReleased atomic.Bool

// beginSessionRelease suppresses Connected revival and exit reconcile for the
// logout teardown and everything after it, until a new session is configured.
func beginSessionRelease() {
	sessionReleased.Store(true)
}

func endSessionRelease() {
	sessionReleased.Store(false)
}

// EndSessionRelease clears the logout latch once a Desktop session is live.
// PUT /session must call this on every successful configure — including the
// skip-restore path (empty desired / Switch Tenant / first login). Otherwise
// FilterPreserved keeps returning nil and the next peer sync drops a manual
// Connect back to Connected=false.
func EndSessionRelease() {
	endSessionRelease()
}

// RestoreDesiredConnections reconnects networks this user last had connected.
// Used after desktop login. Restarts the daemon once if anything changes.
func RestoreDesiredConnections(username, tenantID string) error {
	endSessionRelease()
	return restoreDesiredConnections(username, tenantID, uiapi.RestrictToSingleNetwork(), true)
}

// ApplyDesiredConnectedFlags sets node.Connected from persisted desired state
// without restarting. Call after Pull and before building the WireGuard iface
// so reboot / daemon reset comes up on the last connected networks.
func ApplyDesiredConnectedFlags() {
	if skipDesiredRestoreOnce.Swap(false) {
		slog.Info("skipping desired connection restore after session release")
		forceDisconnectAllNodes()
		return
	}
	if !uiapi.IsSessionActive() {
		return
	}
	user, tenant := uiapi.SessionIdentity()
	_ = restoreDesiredConnections(user, tenant, uiapi.RestrictToSingleNetwork(), false)
}

func restoreDesiredConnections(username, tenantID string, restrictSingle, restart bool) error {
	// Keep networks that are not joined yet — tenant switch re-register leaves
	// an empty node map; restore must join via ConnectNetwork, not drop them.
	desired := config.GetDesiredNetworks(username, tenantID)
	if restrictSingle && len(desired) > 1 {
		desired = desired[len(desired)-1:]
	}
	slog.Debug("restoreDesiredConnections",
		"user", username, "tenant", tenantID, "desired", desired,
		"restrict_single", restrictSingle, "restart", restart,
		"local_nodes", len(config.GetNodes()))
	if len(desired) == 0 {
		slog.Debug("restore: no desired networks after filter")
		return nil
	}
	if uiapi.ShouldAbortSessionRestore() {
		slog.Debug("restore: aborted before network phase")
		return nil
	}
	uiapi.SetRestorePhase(uiapi.RestorePhaseNetworks)
	changed := false
	needApply := false
	token := uiapi.SessionAuthToken()
	server := config.CurrServer
	for _, network := range desired {
		if uiapi.ShouldAbortSessionRestore() {
			return nil
		}
		nodes := config.GetNodes()
		node, ok := nodes[network]
		if !ok {
			slog.Debug("restore: not_joined; join+ConnectWithoutRestart", "network", network)
			if token == "" {
				continue
			}
			// Avoid ConnectNetwork here: it ApplyConnectionChange per network and
			// flaps peers for nets already marked connected earlier in this loop.
			if err := joinAndMarkConnectedForRestore(network, server, token); err != nil {
				slog.Warn("failed to restore connection (join)",
					"network", network, "error", err)
				continue
			}
			changed = true
			continue
		}
		if node.Connected {
			slog.Debug("restore: already_connected; will apply peers", "network", network)
			needApply = true
			continue
		}
		// Same posture/JIT gate as ConnectNetwork — restore must not bypass it.
		if token != "" {
			if err := checkDeviceNetworkAccess(network, server, token); err != nil {
				slog.Warn("skipping restore: network access blocked",
					"network", network, "error", err)
				continue
			}
		}
		if err := functions.ConnectWithoutRestart(network); err != nil {
			slog.Warn("failed to restore connection", "network", network, "error", err)
			continue
		}
		slog.Debug("restore: ConnectWithoutRestart ok (no iface apply)", "network", network)
		changed = true
	}
	if needApply && restart {
		// Defer iface apply to ApplyReconnectInProcess below. Applying here and
		// again after exit re-select flaps tunnels the GUI already showed as up.
		slog.Debug("restore: deferring peer apply for already-connected desired nets")
		changed = true
	}
	if !restart {
		return nil
	}
	if uiapi.ShouldAbortSessionRestore() {
		return nil
	}
	egressID := strings.TrimSpace(config.GetDesiredEgressID(username, tenantID))
	exitNetwork := strings.TrimSpace(config.GetDesiredExitNetwork(username, tenantID))
	token = uiapi.SessionAuthToken()
	exitNetwork, autoExit := exitRestoreUsesAuto(username, tenantID, exitNetwork, token)
	wantIGW := desiredWantsIGW(username, tenantID) || autoExit
	// Normalize want_igw before iface/MQTT apply so early paths do not skip with
	// want_igw=false while an egress id or auto_exit is already stored.
	if wantIGW && !config.GetDesiredWantIGW(username, tenantID) {
		if autoExit {
			_ = config.SetDesiredAutoExitNode(username, tenantID, exitNetwork, egressID)
		} else if egressID != "" {
			_ = config.SetDesiredExitNode(username, tenantID, exitNetwork, egressID)
		} else {
			_ = config.SetDesiredWantIGW(username, tenantID, true)
		}
	}
	if !changed && !wantIGW {
		return nil
	}

	// Brief wait for Connected — do not burn the full 10s before exit re-select.
	pull, err := functions.WaitForReconnectHostPullTimeout(desired, false, restoreConnectedTimeout)
	if err != nil {
		slog.Warn("host pull after reconnect still stale; continuing restore", "error", err)
	}
	if uiapi.ShouldAbortSessionRestore() {
		return nil
	}
	reassertDesiredConnected(desired)

	if wantIGW {
		uiapi.SetRestorePhase(uiapi.RestorePhaseExit)
		if exitNetwork == "" {
			exitNetwork = desired[len(desired)-1]
		}
		var selErr error
		// A peer update can install the exit while restore is still working. Once
		// routing is live there is nothing to re-select, and continuing would hold
		// the GUI on "Reconnecting exit node" long after the tunnel is usable.
		exitDeadline := time.Now().Add(exitPhaseDeadline)
		exitPhaseDone := func() bool {
			if wireguard.IGWRoutingActive() {
				logger.Log(0, "exit re-select short-circuited: exit routing already active")
				return true
			}
			if time.Now().After(exitDeadline) {
				logger.Log(0, "exit re-select deadline reached; continuing restore")
				return true
			}
			return false
		}
		if token != "" && autoExit {
			for attempt := 1; attempt <= exitReselectAttempts; attempt++ {
				if uiapi.ShouldAbortSessionRestore() {
					return nil
				}
				if exitPhaseDone() {
					selErr = nil
					break
				}
				var node *models.DeviceExitNode
				node, selErr = SelectNearestDeviceExitNode(exitNetwork, token)
				if selErr != nil {
					for _, network := range desired {
						if network == exitNetwork {
							continue
						}
						node, selErr = SelectNearestDeviceExitNode(network, token)
						if selErr == nil {
							exitNetwork = network
							break
						}
					}
				}
				if selErr == nil && node != nil {
					egressID = strings.TrimSpace(node.EgressID)
					slog.Info("auto-selected nearest exit node during session restore",
						"network", exitNetwork, "egress_id", egressID, "attempt", attempt)
					_ = config.SetDesiredAutoExitNode(username, tenantID, exitNetwork, egressID)
					break
				}
				slog.Info("auto exit select not ready yet",
					"network", exitNetwork, "attempt", attempt, "error", selErr)
				time.Sleep(exitReselectInterval)
			}
		} else {
			if egressID == "" && token != "" {
				if sel, err := GetDeviceSelectedExitNode(exitNetwork, token); err == nil && sel != nil {
					egressID = strings.TrimSpace(sel.EgressID)
				}
				if egressID == "" {
					for _, network := range desired {
						sel, err := GetDeviceSelectedExitNode(network, token)
						if err != nil || sel == nil || strings.TrimSpace(sel.EgressID) == "" {
							continue
						}
						egressID = strings.TrimSpace(sel.EgressID)
						exitNetwork = network
						break
					}
				}
			}
			if egressID != "" && token != "" {
				for attempt := 1; attempt <= exitReselectAttempts; attempt++ {
					if uiapi.ShouldAbortSessionRestore() {
						return nil
					}
					if exitPhaseDone() {
						selErr = nil
						break
					}
					if _, selErr = SelectDeviceExitNode(exitNetwork, token, egressID); selErr == nil {
						slog.Info("re-selected exit node during session restore",
							"network", exitNetwork, "egress_id", egressID, "attempt", attempt)
						_ = config.SetDesiredExitNode(username, tenantID, exitNetwork, egressID)
						break
					}
					slog.Info("exit re-select not ready yet",
						"network", exitNetwork, "attempt", attempt, "error", selErr)
					time.Sleep(exitReselectInterval)
				}
			}
		}
		if token == "" || (egressID == "" && !autoExit) {
			slog.Warn("cannot re-select exit node during restore; missing egress id or session token",
				"want_igw", wantIGW, "auto_exit", autoExit, "egress_id", egressID,
				"exit_network", exitNetwork, "has_token", token != "")
		} else if selErr != nil {
			slog.Warn("failed to re-select exit node during restore",
				"network", exitNetwork, "auto_exit", autoExit, "egress_id", egressID, "error", selErr)
		} else {
			uiapi.SetRestorePhase(uiapi.RestorePhaseRoutes)
			// Short wait for ChangeDefaultGw; peer updates may finish routes after we return.
			if igwPull, igwErr := functions.WaitForReconnectHostPullTimeout(desired, true, restoreIGWTimeout); igwErr != nil {
				slog.Warn("host pull after exit re-select still stale", "error", igwErr)
				if !pull.ChangeDefaultGw {
					pull = igwPull
				}
			} else {
				pull = igwPull
			}
		}
	}

	if uiapi.ShouldAbortSessionRestore() {
		return nil
	}
	uiapi.SetRestorePhase(uiapi.RestorePhaseRoutes)
	// Apply in-process. A SIGHUP restart tears down routes and re-hole-punches
	// before IGW can be reinstalled, which is the login delay users see.
	if err := functions.ApplyReconnectInProcess(pull, wantIGW); err != nil {
		// Soft Restart keeps uiapi up on Windows (in-process reset).
		slog.Debug("login restore: in-process reconnect apply failed; falling back to daemon soft restart", "error", err)
		if uiapi.ShouldAbortSessionRestore() {
			return nil
		}
		if err := daemon.Restart(); err != nil {
			if err := daemon.Start(); err != nil {
				return fmt.Errorf("daemon restart failed %w", err)
			}
		}
	}
	// Ensure system-wide DNS after exit restore even if Start ran earlier in
	// SplitDNS mode (listener already up; Configure must run again with CurrGw).
	dns.ScheduleReconfigure()
	return nil
}

func reassertDesiredConnected(networks []string) {
	for _, network := range networks {
		nodes := config.GetNodes()
		node, ok := nodes[network]
		if !ok || node.Connected {
			continue
		}
		if err := functions.ConnectWithoutRestart(network); err != nil {
			slog.Warn("failed to reassert connection after pull", "network", network, "error", err)
		}
	}
}

func filterDesiredNetworks(desired []string, restrictSingle bool) []string {
	nodes := config.GetNodes()
	out := make([]string, 0, len(desired))
	for _, network := range desired {
		if _, ok := nodes[network]; !ok {
			continue
		}
		out = append(out, network)
	}
	if restrictSingle && len(out) > 1 {
		out = out[len(out)-1:]
	}
	return out
}

func forceDisconnectAllNodes() {
	changed := false
	for network, node := range config.GetNodes() {
		if !node.Connected {
			continue
		}
		node.Connected = false
		config.UpdateNodeMap(network, node)
		changed = true
	}
	if changed {
		if err := config.WriteNodeConfig(); err != nil {
			slog.Warn("failed to persist disconnected state after logout", "error", err)
		}
	}
}

func filterPreservedConnections(networks map[string]struct{}) map[string]struct{} {
	if sessionReleased.Load() {
		return nil
	}
	if !uiapi.IsSessionActive() {
		return networks
	}
	user, tenant := uiapi.SessionIdentity()
	desired := filterDesiredNetworks(config.GetDesiredNetworks(user, tenant), uiapi.RestrictToSingleNetwork())
	if len(desired) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(desired))
	for _, network := range desired {
		allowed[network] = struct{}{}
	}
	filtered := make(map[string]struct{}, len(networks))
	for network := range networks {
		if _, ok := allowed[network]; ok {
			filtered[network] = struct{}{}
		}
	}
	return filtered
}

// reassertDesiredConnectedFlags forces Connected=true for networks in desired
// state. Covers login restore races where a peer update arrives before/without
// a prior local Connected=true snapshot.
func reassertDesiredConnectedFlags() {
	if sessionReleased.Load() || !uiapi.IsSessionActive() {
		return
	}
	user, tenant := uiapi.SessionIdentity()
	desired := filterDesiredNetworks(config.GetDesiredNetworks(user, tenant), uiapi.RestrictToSingleNetwork())
	if len(desired) == 0 {
		return
	}
	keep := make(map[string]struct{}, len(desired))
	for _, network := range desired {
		keep[network] = struct{}{}
	}
	functions.KeepLocallyConnected(keep)
}

func refreshHostPullAfterReconnect(prev models.HostPull, prevErr error) (models.HostPull, error) {
	if !uiapi.IsSessionActive() {
		return prev, prevErr
	}
	user, tenant := uiapi.SessionIdentity()
	desired := filterDesiredNetworks(config.GetDesiredNetworks(user, tenant), uiapi.RestrictToSingleNetwork())
	if len(desired) == 0 {
		return prev, prevErr
	}
	nodes := config.GetNodes()
	anyConnected := false
	for _, network := range desired {
		if node, ok := nodes[network]; ok && node.Connected {
			anyConnected = true
			break
		}
	}
	if !anyConnected {
		return prev, prevErr
	}
	wantIGW := config.GetDesiredWantIGW(user, tenant)
	if prevErr == nil && functions.HostPullReadyForReconnect(prev, desired, wantIGW) {
		return prev, nil
	}
	resp, err := functions.WaitForReconnectHostPull(desired, wantIGW)
	if err != nil {
		if prevErr == nil && (resp.ChangeDefaultGw || functions.HostPullHasConnectedNetworks(resp, desired)) {
			return resp, nil
		}
		if prevErr == nil {
			return prev, prevErr
		}
		return resp, err
	}
	return resp, nil
}
