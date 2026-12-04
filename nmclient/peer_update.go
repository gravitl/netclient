package nmclient

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

// PeerUpdateResult summarizes a config-only host peer update apply.
type PeerUpdateResult struct {
	ReplacePeers    bool
	ChangeDefaultGw bool
	ResetNeeded     bool // listen-port / metrics-port / STUN change — native full reset
}

// ApplyPeerUpdateConfig writes HostPeerUpdate fields into local config without
// touching WireGuard devices, DNS daemons, or firewalls. Callers apply the
// resulting peer/DNS/route intent via platform hooks (mobile TunnelConfig,
// desktop SetPeers/IGW).
func ApplyPeerUpdateConfig(peerUpdate models.HostPeerUpdate, hooks ApplyPullHooks) (PeerUpdateResult, error) {
	pullMu.Lock()
	defer pullMu.Unlock()

	var result PeerUpdateResult
	serverName := config.CurrServer
	server := config.GetServer(serverName)
	if server == nil {
		return result, errors.New("server config not found")
	}
	if len(config.GetNodes()) == 0 {
		return result, errors.New("no nodes exist")
	}

	result.ReplacePeers = peerUpdate.ReplacePeers || PeersNeedReplace(peerUpdate.Peers)
	result.ChangeDefaultGw = peerUpdate.ChangeDefaultGw

	config.UpdateHostPeers(peerUpdate.Peers)

	if len(peerUpdate.Nodes) > 0 {
		if hooks.PreserveConnections != nil {
			hooks.PreserveConnections(peerUpdate.Nodes)
		} else {
			PreserveConnectedFlags(peerUpdate.Nodes)
		}
		_ = config.WriteNodeConfig()
	}

	if peerUpdate.ServerConfig.MetricsPort != 0 && peerUpdate.ServerConfig.MetricsPort != server.MetricsPort {
		logger.Log(0, "metrics port changed; full reset needed")
		result.ResetNeeded = true
	}
	if peerUpdate.Stun != server.Stun || peerUpdate.StunServers != server.StunServers {
		result.ResetNeeded = true
	}
	if peerUpdate.Host.ListenPort != 0 {
		if nc := config.Netclient(); nc != nil && nc.ListenPort != peerUpdate.Host.ListenPort {
			result.ResetNeeded = true
		}
	}

	config.UpdateServerConfig(&peerUpdate.ServerConfig)
	server = config.GetServer(serverName)
	if server == nil {
		return result, errors.New("server config not found")
	}
	dnsNS := peerUpdate.DnsNameservers
	if hooks.FilterDNS != nil {
		dnsNS = hooks.FilterDNS(dnsNS)
	}
	server.DnsNameservers = dnsNS
	server.Stun = peerUpdate.Stun
	server.StunServers = peerUpdate.StunServers
	if tid := strings.TrimSpace(peerUpdate.ServerConfig.TenantID); tid != "" {
		server.TenantID = tid
	}
	config.UpdateServer(server.Name, *server)

	if hooks.UpdateHost != nil {
		hooks.UpdateHost(&peerUpdate.Host)
	} else {
		config.UpdateHost(&peerUpdate.Host)
	}

	if err := config.WriteServerConfig(); err != nil {
		slog.Warn("peer update: write server config", "error", err)
	}
	if err := config.WriteNetclientConfig(); err != nil {
		slog.Warn("peer update: write host config", "error", err)
	}
	return result, nil
}

// PreserveConnectedFlags replaces nodes from the server while keeping local
// Connected flags for networks that already exist.
func PreserveConnectedFlags(nodes []models.Node) {
	prev := config.GetNodes()
	keepConnected := map[string]bool{}
	keepDisconnected := map[string]bool{}
	for name, n := range prev {
		if n.Connected {
			keepConnected[name] = true
		} else {
			keepDisconnected[name] = true
		}
	}
	config.SetNodes(nodes)
	for name, n := range config.GetNodes() {
		if keepDisconnected[name] {
			n.Connected = false
			config.UpdateNodeMap(name, n)
			continue
		}
		if keepConnected[name] {
			n.Connected = true
			config.UpdateNodeMap(name, n)
		}
	}
}

// DecodeHostPeerUpdate unmarshals a decrypted peer-update payload.
func DecodeHostPeerUpdate(data []byte) (models.HostPeerUpdate, error) {
	var peerUpdate models.HostPeerUpdate
	if err := json.Unmarshal(data, &peerUpdate); err != nil {
		return models.HostPeerUpdate{}, err
	}
	return peerUpdate, nil
}
