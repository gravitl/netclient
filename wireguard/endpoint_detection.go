package wireguard

import (
	"maps"
	"net"
	"sync"

	"github.com/gravitl/netclient/cache"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type endpointInputs struct {
	ListenPort int
	interfaces map[[2]string]struct{}
}

func sameEndpointInputs(a, b endpointInputs) bool {
	return a.ListenPort == b.ListenPort && maps.Equal(a.interfaces, b.interfaces)
}

var (
	endpointCacheSnapshotMutex sync.Mutex
	lastPeerHostInfo           map[string]endpointInputs
	lastAllowedIPs             map[string]struct{}
	hostPeersGen               uint64
)

// UpdateHostPeers serializes peer publication with invalidation. Snapshot the
// inputs to detection by value so later edits to the response cannot hide a
// change. Keep entries for live peers on the first update without a baseline.
func UpdateHostPeers(peers []wgtypes.PeerConfig, info models.HostInfoMap) uint64 {
	return publishHostPeers(peers, info, false)
}

// UpdatePulledPeers publishes without scheduling detection. Don't cancel a
// pending pass if it would probe the same endpoints under the same exclusions.
func UpdatePulledPeers(pull models.HostPull) {
	publishHostPeers(pull.Peers, pull.HostNetworkInfo, pull.ServerConfig.EndpointDetection)
}

func publishHostPeers(peers []wgtypes.PeerConfig, info models.HostInfoMap, keepPending bool) uint64 {
	live := make(map[string]endpointInputs, len(peers))
	allowed := make(map[string]struct{})
	for _, p := range peers {
		// getAllAllowedIPs includes even peers marked Remove.
		for _, cidr := range p.AllowedIPs {
			allowed[cidr.String()] = struct{}{}
		}
		if p.Remove {
			continue
		}
		pk := p.PublicKey.String()
		host := info[pk]
		interfaces := make(map[[2]string]struct{}, len(host.Interfaces))
		for _, iface := range host.Interfaces {
			interfaces[[2]string{iface.Name, iface.Address.String()}] = struct{}{}
		}
		live[pk] = endpointInputs{host.ListenPort, interfaces}
	}

	endpointCacheSnapshotMutex.Lock()
	defer endpointCacheSnapshotMutex.Unlock()
	for _, c := range []*sync.Map{&cache.EndpointCache, &cache.SkipEndpointCache} {
		c.Range(func(k, _ any) bool {
			pk, ok := k.(string)
			if !ok {
				return true
			}
			cur, present := live[pk]
			prev, known := lastPeerHostInfo[pk]
			if !present || known && !sameEndpointInputs(prev, cur) {
				c.Delete(pk)
			}
			return true
		})
	}
	if !keepPending || !maps.Equal(lastAllowedIPs, allowed) || !maps.EqualFunc(lastPeerHostInfo, live, sameEndpointInputs) {
		hostPeersGen++
	}
	lastPeerHostInfo, lastAllowedIPs = live, allowed
	config.UpdateHostPeers(peers)
	return hostPeersGen
}

// HostPeersCurrent reports whether a scheduled detection pass is still current.
func HostPeersCurrent(gen uint64) bool {
	endpointCacheSnapshotMutex.Lock()
	defer endpointCacheSnapshotMutex.Unlock()
	return gen == hostPeersGen
}

// HostPeerAllowedIPs returns AllowedIPs from non-removed host peers.
func HostPeerAllowedIPs() []net.IPNet {
	host := config.Netclient()
	if host == nil {
		return nil
	}
	var out []net.IPNet
	for _, p := range host.HostPeers {
		if p.Remove {
			continue
		}
		out = append(out, p.AllowedIPs...)
	}
	return out
}

// EgressRouteCIDRs returns site-egress networks from the models cache
// (including VirtualNAT virtual networks). Used so private-LAN endpoint
// detection does not treat tunnel-reachable VPC IPs as underlays.
func EgressRouteCIDRs() []net.IPNet {
	routes := GetEgressRoutesFromCache()
	if len(routes) == 0 {
		return nil
	}
	var out []net.IPNet
	for _, r := range routes {
		for _, em := range r.EgressRangesWithMetric {
			n := config.ToIPNet(em.Network)
			if em.Nat && em.Mode == schema.VirtualNAT && em.VirtualNetwork != "" {
				n = config.ToIPNet(em.VirtualNetwork)
			}
			if n.IP == nil {
				continue
			}
			out = append(out, n)
		}
	}
	return out
}

// EndpointDetectionSkipCIDRs merges peer AllowedIPs with cached egress CIDRs.
// An IP inside these ranges is reachable via the mesh/egress path, not as a
// direct underlay for WireGuard UDP.
func EndpointDetectionSkipCIDRs(peerAllowed []net.IPNet) []net.IPNet {
	out := make([]net.IPNet, 0, len(peerAllowed)+8)
	out = append(out, peerAllowed...)
	out = append(out, EgressRouteCIDRs()...)
	return out
}

// IPCoveredByCIDRs reports whether ip falls in any of cidrs.
func IPCoveredByCIDRs(ip net.IP, cidrs []net.IPNet) bool {
	if ip == nil || len(cidrs) == 0 {
		return false
	}
	for i := range cidrs {
		if cidrs[i].Contains(ip) {
			return true
		}
	}
	return false
}

// IsMeshRoutedEndpointIP reports whether ip must not be used as a detected
// underlay endpoint (covered by peer AllowedIPs or egress routes).
func IsMeshRoutedEndpointIP(ip net.IP, peerAllowed []net.IPNet) bool {
	return IPCoveredByCIDRs(ip, EndpointDetectionSkipCIDRs(peerAllowed))
}

// DropMeshRoutedEndpointCache removes sticky LAN detections inside mesh/egress
// CIDRs without touching the live device (SetPeers will apply HostPeers next).
func DropMeshRoutedEndpointCache(peerAllowed []net.IPNet) []string {
	cidrs := EndpointDetectionSkipCIDRs(peerAllowed)
	if len(cidrs) == 0 {
		return nil
	}
	var scrubbed []string
	cache.EndpointCache.Range(func(k, v any) bool {
		ev, ok := v.(cache.EndpointCacheValue)
		if !ok || ev.Endpoint == nil || ev.Endpoint.IP == nil {
			return true
		}
		if IPCoveredByCIDRs(ev.Endpoint.IP, cidrs) {
			logger.Log(0, "clearing detected endpoint inside egress/allowed CIDR",
				ev.Endpoint.String(), "peer", fmtPeerKey(k))
			cache.EndpointCache.Delete(k)
			if pk := fmtPeerKey(k); pk != "" {
				scrubbed = append(scrubbed, pk)
			}
		}
		return true
	})
	return scrubbed
}

// ScrubEndpointCacheForMeshRoutes drops bad cached endpoints and restores the
// server-published underlay on the live device (for paths that will not
// immediately SetPeers, e.g. after egress routes are installed).
func ScrubEndpointCacheForMeshRoutes(peerAllowed []net.IPNet) {
	for _, pk := range DropMeshRoutedEndpointCache(peerAllowed) {
		restoreHostPeerPublishedEndpoint(pk)
	}
}

// restoreHostPeerPublishedEndpoint pushes the server HostPeers endpoint back
// onto the live device after a bad LAN detection was cleared.
func restoreHostPeerPublishedEndpoint(peerPubKey string) {
	host := config.Netclient()
	if host == nil || peerPubKey == "" {
		return
	}
	for _, p := range host.HostPeers {
		if p.Remove || p.PublicKey.String() != peerPubKey {
			continue
		}
		if p.Endpoint == nil || p.Endpoint.IP == nil || p.Endpoint.IP.IsUnspecified() {
			return
		}
		_ = UpdatePeer(&wgtypes.PeerConfig{
			PublicKey:                   p.PublicKey,
			Endpoint:                    p.Endpoint,
			AllowedIPs:                  p.AllowedIPs,
			PersistentKeepaliveInterval: p.PersistentKeepaliveInterval,
			ReplaceAllowedIPs:           true,
			UpdateOnly:                  true,
		})
		return
	}
}

func fmtPeerKey(k any) string {
	if s, ok := k.(string); ok {
		return s
	}
	return ""
}
