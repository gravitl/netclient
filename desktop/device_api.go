package desktop

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/functions"
	"github.com/gravitl/netclient/uiapi"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
)

var desktopDeviceOpts = device.Options{AppName: device.AppDesktop}

// Re-export device errors so existing desktop callers keep working.
var (
	ErrJITAccessRequired  = device.ErrJITAccessRequired
	ErrApprovalPending    = device.ErrApprovalPending
	ErrApprovalRequired   = device.ErrApprovalRequired
	ErrDeviceBlocked      = device.ErrDeviceBlocked
	ErrNetworkNotConnected = device.ErrNetworkNotConnected
)

const desktopAppHeader = device.AppDesktop
const deviceHostIDHeader = device.HostIDHeader

// RegisterDeviceOnServer registers the host via the device REST API using a user JWT.
func RegisterDeviceOnServer(server, token string) error {
	server = config.NormalizeServerHost(server)
	if server != "" && config.CurrServer != server {
		_ = config.SetCurrServerCtxInFile(server)
		config.CurrServer = server
	}
	host, err := functions.PrepareRegistrationHost()
	if err != nil {
		return fmt.Errorf("error when checking host values - %w", err)
	}
	resp, err := device.Request(desktopDeviceOpts, http.MethodPost, "/api/v1/device/register", token, host)
	if err != nil {
		return err
	}
	registerResponse, err := device.DecodeRegisterResponse(resp)
	if err != nil {
		return err
	}
	if err := device.EnsureRegisterServerConf(desktopDeviceOpts, &registerResponse, server, token); err != nil {
		return err
	}
	config.CurrServer = registerResponse.ServerConf.Server
	_ = config.SetCurrServerCtxInFile(config.CurrServer)
	functions.HandleRegisterResponse(&registerResponse)
	return nil
}

// FetchDeviceNetworks returns networks visible to the user from the server device API.
func FetchDeviceNetworks(server, token string) ([]models.DeviceNetwork, error) {
	networks, err := fetchDeviceNetworksImpl(server, token)
	if err != nil {
		return nil, err
	}
	enforceAutoExitForConnected(networks, token)
	return networks, nil
}

var autoExitEnforced sync.Map

// networkAutoSelectExit reports whether the server requires auto exit selection.
// Tests replace this.
var networkAutoSelectExit = func(network, server, token string) (bool, error) {
	networks, err := fetchDeviceNetworksImpl(server, token)
	if err != nil {
		return false, err
	}
	for _, n := range networks {
		if n.NetworkID == network {
			return n.AutoSelectExitNode, nil
		}
	}
	return false, nil
}

// selectNearestExitNode selects the nearest exit. Tests replace this.
var selectNearestExitNode = SelectNearestDeviceExitNode

// NetworkRequiresAutoExit reports whether the network forces auto exit selection.
func NetworkRequiresAutoExit(network, server, token string) (bool, error) {
	if strings.TrimSpace(token) == "" || network == "" {
		return false, nil
	}
	return networkAutoSelectExit(network, server, token)
}

func applyEnforcedAutoExit(network, token string) error {
	if strings.TrimSpace(token) == "" {
		return nil
	}
	required, err := networkAutoSelectExit(network, config.CurrServer, token)
	if err != nil || !required {
		return err
	}
	armEnforcedAutoExitDesired(network, "")
	autoExitEnforced.Store(network, struct{}{})
	return nil
}

func armEnforcedAutoExitDesired(network, egressID string) {
	user, tenant, ok := desktopSessionIdentity()
	if !ok {
		return
	}
	egressID = strings.TrimSpace(egressID)
	if egressID == "" {
		egressID = strings.TrimSpace(config.GetDesiredEgressID(user, tenant))
	}
	_ = config.SetDesiredAutoExitNode(user, tenant, network, egressID)
}

func applyDesiredExitAfterConnect(network, token string) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(network) == "" {
		return
	}
	user, tenant, ok := desktopSessionIdentity()
	if !ok || !desiredWantsIGW(user, tenant) {
		return
	}
	exitNet := strings.TrimSpace(config.GetDesiredExitNetwork(user, tenant))
	if exitNet != "" && exitNet != network {
		return
	}
	if uiapi.ShouldDeferAutoExitClaim(network) {
		return
	}
	if config.GetDesiredAutoExit(user, tenant) {
		applyDeferredAutoExitAfterConnect(network, token)
		return
	}
	egressID := strings.TrimSpace(config.GetDesiredEgressID(user, tenant))
	if egressID == "" {
		return
	}
	if cur, err := GetDeviceSelectedExitNode(network, token); err == nil && cur != nil && strings.TrimSpace(cur.EgressID) == egressID {
		_ = config.SetDesiredExitNode(user, tenant, network, egressID)
		return
	}
	if _, err := SelectDeviceExitNode(network, token, egressID); err != nil {
		slog.Warn("re-apply desired exit after connect failed",
			"network", network, "egress_id", egressID, "error", err)
		return
	}
	slog.Info("re-applied desired exit after connect", "network", network, "egress_id", egressID)
}

func applyDeferredAutoExitAfterConnect(network, token string) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(network) == "" {
		return
	}
	user, tenant, ok := desktopSessionIdentity()
	if !ok || !config.GetDesiredAutoExit(user, tenant) {
		return
	}
	exitNet := strings.TrimSpace(config.GetDesiredExitNetwork(user, tenant))
	if exitNet != "" && exitNet != network {
		return
	}
	if uiapi.ShouldDeferAutoExitClaim(network) {
		return
	}
	if cur, err := GetDeviceSelectedExitNode(network, token); err == nil && cur != nil && strings.TrimSpace(cur.EgressID) != "" {
		_ = config.SetDesiredAutoExitNode(user, tenant, network, cur.EgressID)
		return
	}
	node, err := selectNearestExitNode(network, token)
	if err != nil {
		slog.Warn("deferred auto exit select after connect failed", "network", network, "error", err)
		return
	}
	if node != nil {
		_ = config.SetDesiredAutoExitNode(user, tenant, network, node.EgressID)
	}
}

func enforceAutoExitForConnected(networks []models.DeviceNetwork, token string) {
	if strings.TrimSpace(token) == "" {
		return
	}
	nodes := config.GetNodes()
	for _, n := range networks {
		if !n.AutoSelectExitNode {
			autoExitEnforced.Delete(n.NetworkID)
			continue
		}
		node, ok := nodes[n.NetworkID]
		if !ok || !node.Connected {
			continue
		}
		if uiapi.ShouldDeferAutoExitClaim(n.NetworkID) {
			autoExitEnforced.Store(n.NetworkID, struct{}{})
			continue
		}
		armEnforcedAutoExitDesired(n.NetworkID, "")
		if _, done := autoExitEnforced.Load(n.NetworkID); done {
			continue
		}
		autoExitEnforced.Store(n.NetworkID, struct{}{})
		picked, err := selectNearestExitNode(n.NetworkID, token)
		if err != nil {
			autoExitEnforced.Delete(n.NetworkID)
			slog.Warn("auto exit select for connected network failed", "network", n.NetworkID, "error", err)
			continue
		}
		if picked != nil {
			armEnforcedAutoExitDesired(n.NetworkID, picked.EgressID)
		}
	}
}

var fetchDeviceNetworksImpl = func(server, token string) ([]models.DeviceNetwork, error) {
	return device.FetchNetworks(desktopDeviceOpts, server, token)
}

// JoinDeviceNetworkOnServer registers the host on a network via the device API.
func JoinDeviceNetworkOnServer(network, token string) (string, error) {
	return device.JoinNetwork(desktopDeviceOpts, network, token)
}

// LeaveDeviceNetworkOnServer removes the host from a network via the device API.
func LeaveDeviceNetworkOnServer(network, token string) error {
	return device.LeaveNetwork(desktopDeviceOpts, network, token)
}

// CancelDeviceNetworkJoinOnServer cancels a pending join approval request.
func CancelDeviceNetworkJoinOnServer(network, token string) error {
	return device.CancelJoin(desktopDeviceOpts, network, token)
}

// RequestJITOnServer submits a JIT access request via the server user JIT API.
func RequestJITOnServer(network, token, reason string) error {
	return device.RequestJIT(desktopDeviceOpts, network, token, reason)
}

// SyncDeviceWithServer pulls host config and applies it in-process.
func SyncDeviceWithServer(token string) error {
	_ = token
	pullResponse, resetInterface, _, err := functions.Pull(false, true, true)
	if err != nil {
		return err
	}
	pullResponse.ReplacePeers = true
	functions.MQFallbackPull(pullResponse, resetInterface, true)
	return nil
}

// ListDeviceExitNodes returns internet egress exit nodes (requires connected network).
func ListDeviceExitNodes(network, token string) ([]models.DeviceExitNode, error) {
	return listDeviceExitNodes(network, token, true)
}

// ListDeviceExitNodesForUI returns exit nodes for the desktop selector.
func ListDeviceExitNodesForUI(network, token string) ([]models.DeviceExitNode, error) {
	return listDeviceExitNodes(network, token, false)
}

func listDeviceExitNodes(network, token string, requireConnected bool) ([]models.DeviceExitNode, error) {
	connected := device.NetworkLocallyConnected(network)
	if !connected {
		if requireConnected || !uiapi.IsSessionActive() {
			return nil, ErrNetworkNotConnected
		}
		slog.Warn("exit list: network not connected; returning names without overlay probes",
			"network", network)
	}
	nodes, err := device.ListExitNodes(device.ListExitNodesOptions{
		Options:           desktopDeviceOpts,
		RequireConnected:  requireConnected,
		AllowDisconnected: !requireConnected && uiapi.IsSessionActive(),
	}, network, token)
	if err != nil {
		return nil, err
	}
	nodes, skipProbes := hideClearedExitSelection(network, nodes)
	if !skipProbes && connected {
		attachExitNodeLatencies(network, nodes)
	}
	return nodes, nil
}

var (
	clearedExitMu sync.Mutex
	clearedExit   = map[string]struct{}{}
)

func markExitClearedLocally(network string) {
	network = strings.TrimSpace(network)
	if network == "" {
		return
	}
	clearedExitMu.Lock()
	clearedExit[network] = struct{}{}
	clearedExitMu.Unlock()
}

func forgetExitClearedLocally(network string) {
	network = strings.TrimSpace(network)
	clearedExitMu.Lock()
	delete(clearedExit, network)
	clearedExitMu.Unlock()
}

func exitClearedLocally(network string) bool {
	clearedExitMu.Lock()
	_, ok := clearedExit[network]
	clearedExitMu.Unlock()
	return ok
}

func hideClearedExitSelection(network string, nodes []models.DeviceExitNode) ([]models.DeviceExitNode, bool) {
	if !exitClearedLocally(network) {
		return nodes, false
	}
	serverSelected := false
	for i := range nodes {
		if nodes[i].Selected {
			serverSelected = true
			nodes[i].Selected = false
		}
	}
	if !serverSelected {
		forgetExitClearedLocally(network)
		return nodes, false
	}
	return nodes, true
}

func attachExitNodeLatencies(network string, nodes []models.DeviceExitNode) {
	functions.AttachExitNodeOverlayLatencies(network, nodes)
}

// GetDeviceSelectedExitNode returns the currently selected exit node, or nil.
func GetDeviceSelectedExitNode(network, token string) (*models.DeviceExitNode, error) {
	if network == "" {
		return nil, fmt.Errorf("network is required")
	}
	if !device.NetworkLocallyConnected(network) {
		return nil, ErrNetworkNotConnected
	}
	if exitClearedLocally(network) {
		return nil, nil
	}
	node, err := device.GetSelectedExitNode(desktopDeviceOpts, network, token, true)
	if err != nil || node == nil {
		return node, err
	}
	nodes := []models.DeviceExitNode{*node}
	attachExitNodeLatencies(network, nodes)
	return &nodes[0], nil
}

// SelectDeviceExitNode selects or clears the exit node for the device.
func SelectDeviceExitNode(network, token, egressID string) (*models.DeviceExitNode, error) {
	return selectDeviceExitNode(network, token, egressID, false)
}

func selectDeviceExitNodeForReconcile(network, token, egressID string) (*models.DeviceExitNode, error) {
	return selectDeviceExitNode(network, token, egressID, true)
}

func selectDeviceExitNode(network, token, egressID string, forReconcile bool) (*models.DeviceExitNode, error) {
	if network == "" {
		return nil, fmt.Errorf("network is required")
	}
	user, tenant := uiapi.SessionIdentity()
	egressID = strings.TrimSpace(egressID)
	if egressID != "" && !device.NetworkLocallyConnected(network) {
		if !forReconcile || !uiapi.IsSessionActive() {
			return nil, ErrNetworkNotConnected
		}
		slog.Warn("exit reconcile: network not marked connected; still re-selecting",
			"network", network)
	}

	if egressID == "" {
		markExitClearedLocally(network)
		_ = config.ClearDesiredExitNode(user, tenant)
	} else {
		forgetExitClearedLocally(network)
		_ = config.SetDesiredExitNode(user, tenant, network, egressID)
	}

	beginExitSelect()
	defer endExitSelect()

	node, err := device.PutExitNode(desktopDeviceOpts, network, token, egressID, false)
	if err != nil {
		if egressID != "" {
			_ = config.ClearDesiredExitNode(user, tenant)
		}
		return nil, err
	}
	if device.ExitAssignUnconfirmed(egressID, func() string {
		if node == nil {
			return ""
		}
		return node.EgressID
	}()) {
		return nil, fmt.Errorf("server did not assign exit node %s", egressID)
	}
	if egressID == "" || node == nil || strings.TrimSpace(node.EgressID) == "" {
		_ = config.ClearDesiredExitNode(user, tenant)
		functions.RestoreInternetGwAndDNS()
		return nil, nil
	}
	_ = config.SetDesiredExitNode(user, tenant, network, node.EgressID)
	return node, nil
}

func exitAssignUnconfirmed(requested, returned string) bool {
	return device.ExitAssignUnconfirmed(requested, returned)
}

func networkLocallyConnected(network string) bool {
	return device.NetworkLocallyConnected(network)
}

// SelectNearestDeviceExitNode lists exits, picks the nearest available one, and selects it.
func SelectNearestDeviceExitNode(network, token string) (*models.DeviceExitNode, error) {
	if network == "" {
		return nil, fmt.Errorf("network is required")
	}
	if !device.NetworkLocallyConnected(network) {
		return nil, ErrNetworkNotConnected
	}
	functions.WaitExitOverlayProbeGrace(network)
	nodes, err := ListDeviceExitNodes(network, token)
	if err != nil {
		return nil, err
	}
	return selectNearestDeviceExitNodeExcluding(network, token, nodes, nil, false)
}

func selectNearestDeviceExitNodeExcluding(network, token string, nodes []models.DeviceExitNode, exclude map[string]struct{}, forReconcile bool) (*models.DeviceExitNode, error) {
	var err error
	if nodes == nil {
		nodes, err = listDeviceExitNodes(network, token, !forReconcile)
		if err != nil {
			return nil, err
		}
	}
	pick, ok := device.PickNearestAvailableExitNode(nodes, exclude)
	if !ok || strings.TrimSpace(pick.EgressID) == "" {
		return nil, fmt.Errorf("no available exit nodes on network %s", network)
	}
	user, tenant := uiapi.SessionIdentity()
	prevEgress := strings.TrimSpace(config.GetDesiredEgressID(user, tenant))
	prevNetwork := strings.TrimSpace(config.GetDesiredExitNetwork(user, tenant))
	if prevNetwork == "" {
		prevNetwork = network
	}
	restoreAutoDesired := func() {
		_ = config.SetDesiredAutoExitNode(user, tenant, prevNetwork, prevEgress)
	}

	_ = config.SetDesiredAutoExitNode(user, tenant, network, pick.EgressID)

	beginExitSelect()
	defer endExitSelect()

	current, err := GetDeviceSelectedExitNode(network, token)
	if err != nil {
		slog.Warn("failed to read current exit before auto-select", "network", network, "error", err)
	}
	if current != nil && strings.TrimSpace(current.EgressID) != "" && current.EgressID != pick.EgressID {
		if _, err := device.PutExitNode(desktopDeviceOpts, network, token, "", true); err != nil {
			restoreAutoDesired()
			return nil, err
		}
	}
	if current == nil || current.EgressID != pick.EgressID {
		node, err := device.PutExitNode(desktopDeviceOpts, network, token, pick.EgressID, false)
		if err != nil {
			restoreAutoDesired()
			return nil, err
		}
		if node == nil || node.EgressID == "" {
			restoreAutoDesired()
			return nil, fmt.Errorf("server did not select exit node %s", pick.EgressID)
		}
		pick = *node
	}
	_ = config.SetDesiredAutoExitNode(user, tenant, network, pick.EgressID)
	return &pick, nil
}

// DropNetworkExitSelection clears the server exit on one network.
func DropNetworkExitSelection(network, token string) error {
	if strings.TrimSpace(network) == "" || strings.TrimSpace(token) == "" {
		return nil
	}
	_, err := device.PutExitNode(desktopDeviceOpts, network, token, "", false)
	return err
}

func putDeviceExitNode(network, token, egressID string, force bool) ([]byte, error) {
	return putDeviceExitNodeTimeout(network, token, egressID, force, 0)
}

func putDeviceExitNodeTimeout(network, token, egressID string, force bool, timeout time.Duration) ([]byte, error) {
	// Used by logout paths that need raw body/timeout; keep via device.RequestWithHost.
	path := "/api/v1/device/networks/" + url.PathEscape(network) + "/exit_node"
	return device.RequestWithHost(desktopDeviceOpts, http.MethodPut, path, token, models.DeviceExitNodeSelectionReq{
		EgressID: egressID,
		Force:    force,
	}, true, timeout)
}

func joinAndMarkConnectedForRestore(network, server, token string) error {
	if token != "" {
		if err := checkDeviceNetworkAccess(network, server, token); err != nil {
			return err
		}
	}
	nodes := config.GetNodes()
	if _, ok := nodes[network]; !ok {
		if token == "" {
			return fmt.Errorf("network %s is not joined", network)
		}
		status, err := JoinDeviceNetworkOnServer(network, token)
		if err != nil {
			return err
		}
		if status != "joined" && status != "" {
			return fmt.Errorf("unexpected join status: %s", status)
		}
		if _, _, _, err = functions.Pull(false, true, false); err != nil {
			return fmt.Errorf("failed to sync after join: %w", err)
		}
		if len(config.Netclient().HostPeers) == 0 {
			if _, _, _, err = functions.Pull(false, true, true); err != nil {
				logger.Log(0, "restore join", network, "refresh pull:", err.Error())
			}
		}
	}
	if err := functions.ConnectWithoutRestart(network); err != nil {
		if err.Error() == "node already connected" {
			return nil
		}
		return err
	}
	return nil
}

// ConnectNetwork joins (if needed) then connects locally.
func ConnectNetwork(network, server, token string) error {
	slog.Debug("ConnectNetwork start",
		"network", network, "server", server, "token_set", strings.TrimSpace(token) != "",
		"local", connectDebugLocalNodes())
	if token != "" {
		if err := checkDeviceNetworkAccess(network, server, token); err != nil {
			slog.Debug("ConnectNetwork access check failed", "network", network, "error", err)
			logger.Log(0, "connect", network, "access check failed:", err.Error())
			return err
		}
	}
	nodes := config.GetNodes()
	if _, ok := nodes[network]; !ok {
		if token == "" {
			err := fmt.Errorf("network %s is not joined", network)
			logger.Log(0, "connect", network, "failed:", err.Error())
			return err
		}
		status, err := JoinDeviceNetworkOnServer(network, token)
		if err != nil {
			logger.Log(0, "connect", network, "join failed:", err.Error())
			return err
		}
		if status != "joined" && status != "" {
			err := fmt.Errorf("unexpected join status: %s", status)
			logger.Log(0, "connect", network, "failed:", err.Error())
			return err
		}
		pull, _, _, err := functions.Pull(false, true, false)
		if err != nil {
			err = fmt.Errorf("failed to sync after join: %w", err)
			logger.Log(0, "connect", network, "failed:", err.Error())
			return err
		}
		if len(config.Netclient().HostPeers) == 0 {
			pull, _, _, err = functions.Pull(false, true, true)
			if err != nil {
				logger.Log(0, "connect", network, "refresh pull after join:", err.Error())
			} else {
				_ = pull
			}
		}
	}
	if err := functions.Connect(network); err != nil {
		if err.Error() == "node already connected" {
			if applyErr := functions.ApplyConnectionChange("connect"); applyErr != nil {
				return applyErr
			}
			return nil
		}
		return err
	}
	return nil
}

func checkDeviceNetworkAccess(network, server, token string) error {
	nets, err := FetchDeviceNetworks(server, token)
	if err != nil {
		return err
	}
	for _, n := range nets {
		if n.NetworkID != network {
			continue
		}
		if n.Status == "blocked" {
			return ErrDeviceBlocked
		}
		if n.Status == "jit_required" || (n.JITAppliesToUser && !n.HasJITAccess) {
			return ErrJITAccessRequired
		}
		return nil
	}
	return nil
}

func connectDebugLocalNodes() string {
	nodes := config.GetNodes()
	parts := make([]string, 0, len(nodes))
	for name, n := range nodes {
		parts = append(parts, fmt.Sprintf("%s(conn=%v,id=%s)", name, n.Connected, n.ID.String()))
	}
	return fmt.Sprintf("%d%v", len(nodes), parts)
}

func connectDebugPullNodes(nodes []models.Node) string {
	parts := make([]string, 0, len(nodes))
	for _, n := range nodes {
		parts = append(parts, fmt.Sprintf("%s(conn=%v,id=%s)", n.Network, n.Connected, n.ID.String()))
	}
	return fmt.Sprintf("%d%v", len(nodes), parts)
}
