package nmclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/gravitl/netmaker/scope"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var pullMu sync.Mutex

// ApplyPullHooks customizes host-pull config application for desktop/headless.
type ApplyPullHooks struct {
	// PreserveConnections replaces local nodes while keeping Connected flags.
	// When nil, nodes are set from the server payload as-is.
	PreserveConnections func(nodes []models.Node)
	// UpdateHost merges the server host into local config.
	// When nil, config.UpdateHost is used.
	UpdateHost func(host *schema.Host)
	// FilterDNS filters DNS nameservers before they are stored on the server.
	// When nil, nameservers are stored unchanged.
	FilterDNS func(nameservers []models.Nameserver) []models.Nameserver
}

// ApplyPullResult summarizes side effects of applying a host pull.
type ApplyPullResult struct {
	ResetInterface     bool
	ReplacePeers       bool
	MetricsPortChanged bool
}

// FetchHostPull GETs /api/v1/host without writing local config.
func FetchHostPull(resetIfFailedOvered, refresh bool) (models.HostPull, error) {
	server, serverName := config.ResolveServer(config.CurrServer)
	if server == nil {
		return models.HostPull{}, errors.New("server config not found")
	}
	if serverName != config.CurrServer {
		config.CurrServer = serverName
		_ = config.SetCurrServerCtxInFile(serverName)
	}
	if strings.TrimSpace(server.Server) == "" {
		return models.HostPull{}, errors.New("not registered to server")
	}
	token, err := auth.AuthenticateWithOptions(server, config.Netclient(), auth.AuthenticateOptions{
		CleanupOnUnauthorized: false,
	})
	if err != nil {
		return models.HostPull{}, err
	}

	url := fmt.Sprintf("%s/api/v1/host?reset_failovered=%v&refresh=%v",
		config.APIBaseURL(config.NormalizeServerAPI(server.API)), resetIfFailedOvered, refresh)
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	auth.ApplyAPIHeaders(headers, token, config.Netclient())
	headers.Set(scope.HeaderTenantID, config.Netclient().TenantID)
	respBytes, err := ncutils.SendRequest(http.MethodGet, url, headers, nil)
	if err != nil {
		if denyErr := auth.AsMDMDenied(err); errors.Is(denyErr, auth.ErrMDMDenied) {
			return models.HostPull{}, denyErr
		}
		return models.HostPull{}, err
	}

	var pullResponse models.HostPull
	if err := json.Unmarshal(respBytes.Bytes(), &pullResponse); err != nil {
		return models.HostPull{}, err
	}
	return pullResponse, nil
}

// PeersNeedReplace reports whether the peer public-key set changed.
func PeersNeedReplace(incomingPeers []wgtypes.PeerConfig) bool {
	hostPeers := config.Netclient().HostPeers
	if len(incomingPeers) != len(hostPeers) {
		return true
	}
	hostpeerMap := make(map[string]struct{}, len(hostPeers))
	for _, hostPeer := range hostPeers {
		hostpeerMap[hostPeer.PublicKey.String()] = struct{}{}
	}
	incomingPeerMap := make(map[string]struct{}, len(incomingPeers))
	for _, peer := range incomingPeers {
		incomingPeerMap[peer.PublicKey.String()] = struct{}{}
		if _, ok := hostpeerMap[peer.PublicKey.String()]; !ok {
			return true
		}
	}
	for _, hostPeer := range hostPeers {
		if _, ok := incomingPeerMap[hostPeer.PublicKey.String()]; !ok {
			return true
		}
	}
	return false
}

// ApplyHostPull writes a host-pull response into local config. It does not
// restart any OS service or touch the WireGuard device.
func ApplyHostPull(pullResponse models.HostPull, hooks ApplyPullHooks) (ApplyPullResult, error) {
	pullMu.Lock()
	defer pullMu.Unlock()

	var result ApplyPullResult
	serverName := config.CurrServer
	server := config.GetServer(serverName)
	if server == nil {
		return result, errors.New("server config not found")
	}

	for _, pullNode := range pullResponse.Nodes {
		nodeMap := config.GetNodes()
		currNode, ok := nodeMap[pullNode.Network]
		if !ok {
			result.ResetInterface = true
			break
		}
		if currNode.Address.IP.String() != pullNode.Address.IP.String() {
			result.ResetInterface = true
			break
		}
		if currNode.Address6.IP.String() != pullNode.Address6.IP.String() {
			result.ResetInterface = true
			break
		}
	}
	if len(config.GetNodes()) != len(pullResponse.Nodes) {
		result.ResetInterface = true
	}
	if config.Netclient().ListenPort != pullResponse.Host.ListenPort {
		result.ResetInterface = true
	}
	if pullResponse.ServerConfig.MetricsPort != 0 && pullResponse.ServerConfig.MetricsPort != server.MetricsPort {
		logger.Log(0, fmt.Sprintf("metrics port changed from %d to %d",
			server.MetricsPort, pullResponse.ServerConfig.MetricsPort))
		result.MetricsPortChanged = true
	}

	result.ReplacePeers = PeersNeedReplace(pullResponse.Peers)
	config.UpdateHostPeers(pullResponse.Peers)
	config.UpdateServerConfig(&pullResponse.ServerConfig)
	if srv := config.GetServer(serverName); srv != nil {
		_ = config.RefreshControlPlaneEndpoints(srv)
	}
	config.SyncTenantID(pullResponse.Host.ID, pullResponse.ServerConfig.TenantID)
	if tid := strings.TrimSpace(pullResponse.ServerConfig.TenantID); tid != "" {
		if srv := config.GetServer(serverName); srv != nil && strings.TrimSpace(srv.TenantID) == "" {
			srv.TenantID = tid
			config.UpdateServer(srv.Name, *srv)
			if err := config.WriteServerConfig(); err != nil {
				logger.Log(0, "pull for server", serverName, "failed to backfill tenant id:", err.Error())
			}
		}
	}

	if hooks.PreserveConnections != nil {
		hooks.PreserveConnections(pullResponse.Nodes)
	} else {
		config.SetNodes(pullResponse.Nodes)
	}

	if hooks.UpdateHost != nil {
		hooks.UpdateHost(&pullResponse.Host)
	} else {
		config.UpdateHost(&pullResponse.Host)
	}

	server, serverName = config.ResolveServer(serverName)
	if server == nil {
		return result, errors.New("server config not found")
	}
	server = config.GetServer(serverName)
	dnsNS := pullResponse.DnsNameservers
	if hooks.FilterDNS != nil {
		dnsNS = hooks.FilterDNS(dnsNS)
	}
	server.DnsNameservers = dnsNS
	config.UpdateServer(server.Name, *server)
	if err := config.WriteServerConfig(); err != nil {
		logger.Log(0, "pull for server", serverName, "failed to write server config:", err.Error())
	}
	if err := config.WriteNetclientConfig(); err != nil {
		logger.Log(0, "pull for server", serverName, "failed to write host config:", err.Error())
	}
	if err := config.WriteNodeConfig(); err != nil {
		logger.Log(0, "pull for server", serverName, "failed to write node config:", err.Error())
	}
	logger.Log(0, "completed pull for server", serverName)
	return result, nil
}

// Pull fetches and applies host config without restarting a daemon.
func Pull(resetIfFailedOvered, refresh bool, hooks ApplyPullHooks) (models.HostPull, ApplyPullResult, error) {
	pullResponse, err := FetchHostPull(resetIfFailedOvered, refresh)
	if err != nil {
		return models.HostPull{}, ApplyPullResult{}, err
	}
	result, err := ApplyHostPull(pullResponse, hooks)
	if err != nil {
		return models.HostPull{}, result, err
	}
	return pullResponse, result, nil
}
