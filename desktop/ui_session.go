package desktop

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/dns"
	"github.com/gravitl/netclient/functions"
	"github.com/gravitl/netclient/internal/appproxy"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/uiapi"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/scope"
	"golang.org/x/exp/slog"
)

var (
	registerDeviceOnServerForSession = RegisterDeviceOnServer
	leaveHostOnTenantForSession      = leaveHostOnTenant
	pullForSession                   = functions.Pull
	sessionAuthTokenForUnregister    = uiapi.SessionAuthToken
	sessionIdentityForUnregister     = uiapi.SessionIdentity
)

// IsRegisteredToServer reports whether netclient is fully registered to the given server.
// Partial Settings entries (API only, empty Server and TenantID) do not count;
// classic enrollments with Server set but empty TenantID do.
func IsRegisteredToServer(server string) bool {
	return config.IsRegisteredToServer(server)
}

// RegisterSession registers or refreshes a desktop UI session against a server.
// password is ignored (legacy desktop clients may still send it); authToken must be the user JWT.
// tenantID may be empty for classic non-MSP on-prem; MSP/SaaS should pass the workspace tenant.
func RegisterSession(server, username, authToken, password, tenantID string) error {
	_ = password
	server = config.NormalizeServerHost(server)
	tenantID = strings.TrimSpace(tenantID)
	if server == "" {
		return fmt.Errorf("server not configured")
	}
	if username == "" || authToken == "" {
		return fmt.Errorf("username and auth token are required")
	}
	if key := config.ResolveServerKey(server); key != "" {
		server = key
	}

	// Pull runs before uiapi.setSession stores the JWT. Expose the request
	// token so user-owned Authenticate does not fail closed mid-login.
	auth.SetPendingUserToken(authToken)
	defer auth.SetPendingUserToken("")

	if config.CurrServer != server {
		if err := config.SetCurrServerCtxInFile(server); err != nil {
			return err
		}
		config.CurrServer = server
		config.MarkServerContextChanged()
	}

	// Host JWT is process-global and keyed only by expiry — never reuse a token
	// minted against a previous CurrServer after a GUI server switch.
	auth.CleanJwtToken()

	alreadyRegistered := IsRegisteredToServer(server)
	tenantMatches := sessionTenantMatches(server, tenantID)
	prevTenant := previousEnrollmentTenant(server)
	srvTenant, srvIdentity := "", ""
	if srv := config.GetServer(server); srv != nil {
		srvTenant = strings.TrimSpace(srv.TenantID)
		srvIdentity = strings.TrimSpace(srv.Server)
	}
	// The host on this machine is owned by whoever registered it. A different
	// user must re-register so the server rebinds the device; otherwise join
	// fails with "host does not belong to user".
	owner := ""
	hostTenant := ""
	if host := config.Netclient(); host != nil {
		owner = strings.TrimSpace(host.OwnerUsername)
		hostTenant = strings.TrimSpace(host.TenantID)
	}
	ownerMatches := owner == "" || owner == username

	slog.Info("RegisterSession begin",
		"server", server, "user", username, "tenant", tenantID,
		"already_registered", alreadyRegistered, "tenant_matches", tenantMatches,
		"prev_tenant", prevTenant, "host_tenant", hostTenant,
		"servers_json_server", srvIdentity, "servers_json_tenant", srvTenant,
		"owner", owner, "owner_matches", ownerMatches)

	// MSP tenant switch: server rejects the same host UUID under a new tenant
	// ("host already registered to another tenant"). Leave the previous tenant
	// before re-registering. Capture prevTenant before applySessionTenant.
	// Classic non-MSP login uses tenantID="" — do not DELETE the host just to
	// clear a stale local TenantID stamp (that re-enrolled every login and
	// showed "Setting up… / Registering this device" for existing devices).
	if alreadyRegistered && !tenantMatches && tenantID != "" && prevTenant != "" && prevTenant != tenantID {
		slog.Info("session: leaving previous tenant before register",
			"server", server, "from", prevTenant, "to", tenantID)
		// Arm before leave HTTP: server may publish DELETE_HOST immediately, and
		// handling it would ForceLogout mid-switch before we can ignore it.
		// Capture identity before clearLocalEnrollmentAfterTenantLeave.
		leftHostID := ""
		if host := config.Netclient(); host != nil {
			leftHostID = host.ID.String()
		}
		functions.ArmIgnoreStaleDeleteHost(prevTenant, leftHostID)
		if err := leaveHostOnTenantForSession(server, prevTenant, authToken); err != nil {
			slog.Warn("session: leave previous tenant failed; continuing to register",
				"from", prevTenant, "error", err)
		}
		clearLocalEnrollmentAfterTenantLeave(server)
		alreadyRegistered = IsRegisteredToServer(server)
	}

	applySessionTenant(server, tenantID)
	// Re-check after stamping: classic "" clears a leftover UUID without re-enroll.
	tenantMatches = sessionTenantMatches(server, tenantID)

	needRegister := !alreadyRegistered || !tenantMatches || !ownerMatches
	slog.Info("RegisterSession decide",
		"server", server, "tenant", tenantID,
		"already_registered", alreadyRegistered, "tenant_matches", tenantMatches,
		"owner_matches", ownerMatches, "need_register", needRegister)
	if needRegister {
		slog.Info("RegisterSession calling RegisterDeviceOnServer", "server", server, "tenant", tenantID)
		if err := registerDeviceOnServerForSession(server, authToken); err != nil {
			// Host may still exist under the previous tenant if leave failed or
			// local enrollment tenant was stale. Retry leave+register once.
			if isHostRegisteredToAnotherTenant(err) && prevTenant != "" && prevTenant != tenantID {
				slog.Warn("session: register blocked by previous tenant; retrying leave",
					"from", prevTenant, "error", err)
				leftHostID := ""
				if host := config.Netclient(); host != nil {
					leftHostID = host.ID.String()
				}
				functions.ArmIgnoreStaleDeleteHost(prevTenant, leftHostID)
				if leaveErr := leaveHostOnTenantForSession(server, prevTenant, authToken); leaveErr != nil {
					return fmt.Errorf("%w (also failed to leave previous tenant: %v)", err, leaveErr)
				}
				clearLocalEnrollmentAfterTenantLeave(server)
				applySessionTenant(server, tenantID)
				if err2 := registerDeviceOnServerForSession(server, authToken); err2 != nil {
					return err2
				}
			} else {
				slog.Warn("RegisterSession RegisterDeviceOnServer failed", "error", err)
				return err
			}
		}
		if nc := config.Netclient(); nc != nil {
			slog.Info("RegisterSession after register",
				"host", nc.ID.String(), "owner", nc.OwnerUsername, "tenant", nc.TenantID)
		}
	} else {
		slog.Info("RegisterSession skipping register (already enrolled for this tenant/owner)",
			"server", server, "tenant", tenantID)
	}

	if IsRegisteredToServer(server) {
		slog.Info("RegisterSession pulling after session register/login",
			"server", server, "need_register", needRegister)
		// reset_failovered=false: same-user re-login must keep auto-relay peers
		// (explicit clear is Sync / pull --reset-connections / join).
		if _, _, _, err := pullForSession(false, false, false); err != nil {
			// Host row gone on server (reinstall / admin delete) while local
			// enrollment remains. Re-register without wiping local config first —
			// a failed register must not leave the device permanently unenrolled.
			// 401 / expired JWT is a session problem: return to the UI for logout;
			// do not clear enrollment or re-register.
			slog.Warn("RegisterSession pull failed",
				"server", server, "need_register", needRegister,
				"skipped_register", !needRegister, "error", err)
			if isMissingHostOnServer(err) && !needRegister {
				slog.Warn("session pull: host missing on server, re-registering",
					"server", server, "error", err)
				applySessionTenant(server, tenantID)
				if regErr := registerDeviceOnServerForSession(server, authToken); regErr != nil {
					return regErr
				}
				if _, _, _, err := pullForSession(false, false, false); err != nil {
					return fmt.Errorf("failed to sync with server: %w", err)
				}
			} else {
				return fmt.Errorf("failed to sync with server: %w", err)
			}
		}
	}
	// After POST /server, MQTT may still be on the previous broker. First-time
	// register already defers an in-process reset; re-login to a known server
	// must do the same so the daemon picks up the new context (manual
	// `netclient pull` restarts and masks this).
	if config.ConsumeServerContextChanged() {
		functions.MarkRegistrationResetPending()
	}
	return nil
}

// isMissingHostOnServer reports host authenticate/pull failures where the
// server no longer has this device (common after reinstall with leftover config).
func isMissingHostOnServer(err error) bool {
	return auth.IsMissingHostError(err)
}

func applySessionTenant(server, tenantID string) {
	_ = server
	// Only stamp the host for device API headers. servers.json TenantID is the
	// enrollment signal (IsRegisteredToServer) and must wait for register/pull.
	host := config.Netclient()
	if host != nil && host.TenantID != tenantID {
		host.TenantID = tenantID
		config.UpdateNetclient(*host)
		_ = config.WriteNetclientConfig()
	}
}

func sessionTenantMatches(server, tenantID string) bool {
	tenantID = strings.TrimSpace(tenantID)
	hostTenant := ""
	if host := config.Netclient(); host != nil {
		hostTenant = strings.TrimSpace(host.TenantID)
	}
	if hostTenant != tenantID {
		return false
	}
	if srv := config.GetServer(server); srv != nil {
		srvTenant := strings.TrimSpace(srv.TenantID)
		// Not enrolled yet (no server TenantID): host match is enough.
		if srvTenant == "" {
			return true
		}
		// Classic Desktop login omits tenant_id; servers.json may still hold the
		// server default tenant from enroll — do not force re-register.
		if tenantID == "" {
			return true
		}
		return srvTenant == tenantID
	}
	return tenantID == ""
}

// previousEnrollmentTenant is the tenant this host is currently enrolled under
// (server config preferred, then local host stamp).
func previousEnrollmentTenant(server string) string {
	if srv := config.GetServer(server); srv != nil {
		if t := strings.TrimSpace(srv.TenantID); t != "" {
			return t
		}
	}
	if host := config.Netclient(); host != nil {
		return strings.TrimSpace(host.TenantID)
	}
	return ""
}

func isHostRegisteredToAnotherTenant(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "host already registered to another tenant")
}

// leaveHostOnTenant deletes this device from the given tenant on the server so
// RegisterDevice can enroll the same host UUID under a different MSP tenant.
func leaveHostOnTenant(server, tenantID, userToken string) error {
	tenantID = strings.TrimSpace(tenantID)
	userToken = strings.TrimSpace(userToken)
	if tenantID == "" {
		return nil
	}
	if userToken == "" {
		return errors.New("user token required to leave previous tenant")
	}
	srv := config.GetServer(server)
	if srv == nil {
		return fmt.Errorf("server not found: %s", server)
	}
	api := config.NormalizeServerAPI(srv.API)
	if api == "" {
		api = config.NormalizeServerAPI(srv.APIHost)
	}
	if api == "" {
		return fmt.Errorf("server API not configured: %s", server)
	}
	host := config.Netclient()
	if host == nil || host.ID == uuid.Nil {
		return nil
	}

	url := fmt.Sprintf("%s/api/hosts/%s?force=true", config.APIBaseURL(api), host.ID.String())
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	auth.ApplyAPIHeaders(headers, userToken, host)
	headers.Set(scope.HeaderTenantID, tenantID)

	// One short attempt. Logout / "save new server while old is dead" must not
	// wait on SendRequest's ~minute retry budget against an unreachable API.
	_, err := ncutils.SendRequestOnce(http.MethodDelete, url, headers, nil, 5*time.Second)
	if err == nil {
		return nil
	}
	// Already gone on that tenant — safe to continue registering elsewhere.
	if isMissingHostOnServer(err) {
		return nil
	}
	var notOk ncutils.ErrStatusNotOk
	if errors.As(err, &notOk) && (notOk.Status == http.StatusNotFound || notOk.Status == http.StatusBadRequest) {
		msg := strings.ToLower(notOk.Message)
		if msg == "" || strings.Contains(msg, "not found") || strings.Contains(msg, "no host") {
			return nil
		}
	}
	return err
}

// clearLocalEnrollmentAfterTenantLeave drops nodes/peers and demotes the
// server entry so the next register is treated as a fresh enrollment. Does not
// ForceLogout — caller is mid PUT /session with a pending user JWT.
func clearLocalEnrollmentAfterTenantLeave(server string) {
	ownerBefore := ""
	tenantBefore := ""
	if host := config.Netclient(); host != nil {
		ownerBefore = host.OwnerUsername
		tenantBefore = host.TenantID
	}
	slog.Debug("clearLocalEnrollmentAfterTenantLeave",
		"server", server, "owner_before", ownerBefore, "tenant_before", tenantBefore,
		"nodes_before", len(config.GetNodes()))
	config.DeleteServerHostPeerCfg()
	for k, node := range config.GetNodes() {
		if node.Server == server || config.ResolveServerKey(node.Server) == config.ResolveServerKey(server) {
			config.DeleteNode(k)
		}
	}
	if err := config.WriteNodeConfig(); err != nil {
		slog.Warn("failed to write node config after tenant leave", "error", err)
	}
	_ = wireguard.SetPeers(true)

	if kept := config.DemoteServerToPartial(server); kept != "" {
		config.CurrServer = kept
		_ = config.SetCurrServerCtxInFile(kept)
		if err := config.WriteServerConfig(); err != nil {
			slog.Warn("failed to write server config after tenant leave", "error", err)
		}
	}
	if host := config.Netclient(); host != nil && strings.TrimSpace(host.TenantID) != "" {
		host.TenantID = ""
		config.UpdateNetclient(*host)
		_ = config.WriteNetclientConfig()
	}
	ownerAfter := ""
	tenantAfter := ""
	if host := config.Netclient(); host != nil {
		ownerAfter = host.OwnerUsername
		tenantAfter = host.TenantID
	}
	slog.Debug("clearLocalEnrollment done",
		"owner_after", ownerAfter, "tenant_after", tenantAfter,
		"registered", IsRegisteredToServer(server), "nodes_after", len(config.GetNodes()))
}

// ReleaseSession disconnects all networks and optionally clears server context.
// Currently connected networks (and exit selection) are saved so the next login
// can restore them. Local default routes are restored before disconnect so
// logout does not wait on a daemon restart for internet to return.
//
// When unregisterHost is true (user/tenant handoff on PUT /session only), DELETE
// the host under the current session JWT after local disconnect. That lets a
// different user or MSP tenant enroll this machine next. Normal logout must
// pass unregisterHost=false so the same user can re-login without re-enrolling.
func ReleaseSession(clearServer bool, unregisterHost bool) error {
	defer functions.LogElapsed("logout")()
	slog.Debug("release session",
		"clear_server", clearServer, "unregister_host", unregisterHost,
		"local", connectDebugLocalNodes())
	// Latch before any teardown so peer updates that land mid-logout cannot
	// revive Connected or re-select the exit we are about to clear.
	beginSessionRelease()

	networks := make([]string, 0, len(config.GetNodes()))
	for network, node := range config.GetNodes() {
		if node.Connected {
			networks = append(networks, network)
		}
	}

	user, tenant := uiapi.SessionIdentity()
	// Prefer the persisted want_igw flag: CurrGwNmIP may already be cleared
	// (IGW monitor unhealthy / prior RestoreInternetGw) while exit is still desired.
	wantIGW := config.GetDesiredWantIGW(user, tenant)
	autoExit := config.GetDesiredAutoExit(user, tenant)
	egressID := config.GetDesiredEgressID(user, tenant)
	exitNetwork := config.GetDesiredExitNetwork(user, tenant)
	hasCurrGw := false
	if nc := config.Netclient(); nc != nil && (len(nc.CurrGwNmIP) > 0 || len(nc.CurrGwNmIP6) > 0) {
		wantIGW = true
		hasCurrGw = true
	}
	token := uiapi.SessionAuthToken()

	// Snapshot + restore LAN before any control-plane HTTP. Saving a new server
	// while the old one is dead used to block logout on SendRequest retries
	// (unregister / exit lookup) for ~15–60s.
	if len(networks) > 0 {
		if egressID != "" || autoExit {
			wantIGW = true
			if exitNetwork == "" {
				exitNetwork = networks[len(networks)-1]
			}
		}
		if unregisterHost {
			// User/tenant handoff (or server-change unregister): do not keep
			// reconnect intent for the departing account on this device.
			if err := config.ClearDesiredState(user, tenant); err != nil {
				slog.Warn("failed to clear desired state on session handoff", "error", err)
			}
		} else {
			// Normal logout: persist so the same user can restore on next login.
			// Do not GET exit selection from a possibly-dead API during logout.
			if err := config.SnapshotDesiredState(user, tenant, networks, wantIGW, autoExit, egressID, exitNetwork); err != nil {
				slog.Warn("failed to persist connected networks before logout", "error", err)
			}
		}
		skipNextDesiredRestore()
	}
	if len(networks) > 0 || hasCurrGw {
		functions.RestoreInternetGwAndDNS()
	}

	if len(networks) > 0 {
		// Clear server exit when we persisted exit intent (fixed or auto) to put back later.
		// Otherwise leave server selection intact so restore can still recover it.
		if (egressID != "" || autoExit) && exitNetwork != "" && token != "" {
			done := functions.LogElapsed("logout server exit clear")
			// One attempt — dead previous server must not hold Settings save.
			_, err := putDeviceExitNodeTimeout(exitNetwork, token, "", false, 5*time.Second)
			done()
			if err != nil {
				slog.Warn("failed to clear server exit node on logout", "network", exitNetwork, "error", err)
			}
		}

		var disconnectErr error
		for _, network := range networks {
			// Skip daemon restart per network — iface cleanup below is enough and
			// avoids the long SIGHUP path that made logout with exit feel stuck.
			if err := functions.DisconnectWithoutRestart(network, false); err != nil {
				// Do not return: one failed network must not skip the peer flush
				// below, which is what actually takes the tunnel down.
				slog.Warn("failed to disconnect network on logout", "network", network, "error", err)
				if disconnectErr == nil {
					disconnectErr = err
				}
			}
		}
		_ = wireguard.SetPeers(true)
		if disconnectErr != nil {
			clearEgressOnSessionRelease()
			clearDNSOnLogout()
			// Still unregister on handoff so the next user is not stuck on a
			// previous owner's host, even if one network failed to disconnect.
			if unregisterHost {
				unregisterHostBeforeLogout()
			}
			return disconnectErr
		}
	}
	// Always clear site-egress OS routes on quit/logout. Windows ApplyAddrs
	// does not wipe them (unlike Linux); cache-only remove can miss after
	// InvalidateEgressRouteCache, leaving CIDRs installed after tray Quit.
	clearEgressOnSessionRelease()
	clearDNSOnLogout()
	// Unregister after disconnect so local nodes still exist for teardown, and
	// only on user/tenant handoff (not normal logout).
	if unregisterHost {
		unregisterHostBeforeLogout()
	}
	if clearServer {
		config.CurrServer = ""
		_ = config.SetCurrServerCtxInFile("")
	}
	auth.CleanJwtToken()
	slog.Debug("release session done",
		"unregister_host", unregisterHost, "local", connectDebugLocalNodes())
	return nil
}

// clearEgressOnSessionRelease drops site-egress so Desktop quit cannot leave
// Windows forwarding into the tunnel after disconnect.
func clearEgressOnSessionRelease() {
	wireguard.ClearEgressOnSessionRelease()
	wireguard.RemoveAppProxyRoutes()
	appproxy.StopAll()
}

// clearDNSOnLogout removes Netmaker OS DNS (NRPT on Windows) and listeners.
//
// Logout disconnects with restart=false, so nothing else stops the listeners,
// and the async DNS apply may still be mid-Configure from the exit teardown.
// Stop clears synchronously; the trailing schedule runs after any in-flight
// apply and, with no node connected, only resets.
func clearDNSOnLogout() {
	dns.GetDNSServerInstance().Stop()
	dns.FlushCache()
	dns.ScheduleReconfigure()
}

// unregisterHostBeforeLogout deletes this device from the current tenant while
// the Desktop JWT is still valid, then demotes local enrollment.
func unregisterHostBeforeLogout() {
	token := strings.TrimSpace(sessionAuthTokenForUnregister())
	_, tenant := sessionIdentityForUnregister()
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		tenant = previousEnrollmentTenant(config.CurrServer)
	}
	server := config.CurrServer
	if server == "" || token == "" || tenant == "" {
		return
	}
	hostTenant := ""
	if host := config.Netclient(); host != nil {
		hostTenant = strings.TrimSpace(host.TenantID)
	}
	if !IsRegisteredToServer(server) && hostTenant == "" {
		return
	}
	slog.Info("session: unregistering host before logout",
		"server", server, "tenant", tenant)
	// Arm before leave HTTP so an immediate DELETE_HOST MQTT echo cannot
	// ForceLogout the session we are intentionally tearing down / switching.
	// Capture identity before clearLocalEnrollmentAfterTenantLeave.
	leftHostID := ""
	if host := config.Netclient(); host != nil {
		leftHostID = host.ID.String()
	}
	functions.ArmIgnoreStaleDeleteHost(tenant, leftHostID)
	if err := leaveHostOnTenantForSession(server, tenant, token); err != nil {
		// leaveHostOnTenant already treats missing-host as success (nil). Any
		// remaining error is transient (unreachable API, 5xx, auth mismatch, etc.).
		// Clearing local enrollment blanks TenantID / demotes servers.json, so the
		// next login's previousEnrollmentTenant is empty and the leave+register
		// retry cannot recover — host stays stranded under the old tenant.
		// Keep stamps so RegisterSession can leave then re-enroll.
		slog.Warn("session: unregister before logout failed; keeping local enrollment for leave retry",
			"tenant", tenant, "error", err)
		return
	}
	clearLocalEnrollmentAfterTenantLeave(server)
}
