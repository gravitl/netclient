package appproxy

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/gravitl/netmaker/models"
	proxy "github.com/gravitl/proxy/appproxy"
)

var (
	idMu     sync.RWMutex
	peerIDs  models.PeerMap
	tenantID string
)

// UpdatePeerIDs caches overlay identity for gateway SOCKS connections.
func UpdatePeerIDs(m models.PeerMap, tenant string) {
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
		return proxy.ConnIdentity{}, fmt.Errorf("%w: remote address", proxy.ErrIdentity)
	}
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
		return proxy.ConnIdentity{Ambiguous: count > 1}, fmt.Errorf("%w: overlay peer", proxy.ErrIdentity)
	}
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
