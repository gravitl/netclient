package appproxy

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/gravitl/netmaker/models"
	proxy "github.com/gravitl/proxy/appproxy"
	"golang.org/x/exp/slog"
)

var (
	idMu     sync.RWMutex
	peerIDs  models.PeerMap
	tenantID string
)

// UpdatePeerIDs caches overlay identity for gateway SOCKS connections.
func UpdatePeerIDs(m models.PeerMap, tenant string) {
	slog.Debug("appproxy update peer IDs", "count", len(m), "tenant", tenant)
	idMu.Lock()
	defer idMu.Unlock()
	tenantID = tenant
	if len(m) == 0 {
		return
	}
	cp := make(models.PeerMap, len(m))
	for k, v := range m {
		cp[k] = v
	}
	peerIDs = cp
}

type overlayIdentity struct {
	network string
}

func (o overlayIdentity) Identify(_ context.Context, conn net.Conn) (proxy.ConnIdentity, error) {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		slog.Debug("appproxy identity remote address parse failed", "error", err)
		return proxy.ConnIdentity{}, fmt.Errorf("%w: remote address", proxy.ErrIdentity)
	}
	slog.Debug("appproxy identity lookup", "remote", host, "network", o.network)
	idMu.RLock()
	defer idMu.RUnlock()
	var match *models.IDandAddr
	count := 0
	for _, p := range peerIDs {
		if p.Network != "" && p.Network != o.network {
			continue
		}
		if p.Address == host || p.Address4 == host || p.Address6 == host {
			cp := p
			match = &cp
			count++
		}
	}
	if count != 1 || match == nil || match.HostID == "" {
		slog.Debug("appproxy identity deny", "remote", host, "matches", count)
		return proxy.ConnIdentity{Ambiguous: count > 1}, fmt.Errorf("%w: overlay peer", proxy.ErrIdentity)
	}
	slog.Debug("appproxy identity ok", "remote", host, "host_id", match.HostID, "user", match.UserName)
	path := proxy.PathDirectWG
	if match.TcpProxyEndpoint != "" {
		// Overlay source IP after WireGuard decrypt still identifies the peer.
		// Uplink authentication alone is not used as identity.
		path = proxy.PathDirectWG
	}
	return proxy.ConnIdentity{
		Trusted:   true,
		Path:      path,
		TenantID:  tenantID,
		NetworkID: o.network,
		DeviceID:  match.HostID,
		UserID:    match.UserName,
	}, nil
}
