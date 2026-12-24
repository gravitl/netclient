package wireguard

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gravitl/netclient/cache"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/pqc"
	"github.com/gravitl/netmaker/logger"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	IPv4Network = "0.0.0.0/0"
	IPv6Network = "::/0"
	// IPv6 half-defaults used to divert traffic off the ISP without replacing ::/0.
	ipv6HalfDefaultLow  = "::/1"
	ipv6HalfDefaultHigh = "8000::/1"
)

// shouldBlockIPv6Leak reports whether an IPv4-only exit must pull host IPv6 off
// the ISP. Leaving the LAN ::/0 in place lets Happy Eyeballs prefer AAAA and
// bypass the exit. Divert routes point at the netmaker iface without adding
// peer ::/0 AllowedIPs, so IPv6 fails closed and apps fall back to IPv4 via
// the exit.
func shouldBlockIPv6Leak(gw4, gw6 net.IP) bool {
	return len(gw4) > 0 && len(gw6) == 0
}

// IGWRoutingActive reports whether this host currently has an internet-exit
// default route installed (CurrGwNmIP / CurrGwNmIP6).
//
// Callers outside this package use it to suppress public-IP/STUN detection:
// while the exit default route is up, outbound probes egress through the exit
// node, so any address they report is the exit's, not this host's underlay.
func IGWRoutingActive() bool {
	nc := config.Netclient()
	if nc == nil {
		return false
	}
	return len(nc.CurrGwNmIP) > 0 || len(nc.CurrGwNmIP6) > 0
}

// lastIGWInstallUnixNano is set when SetInternetGw succeeds. Used to ignore
// racing ChangeDefaultGw=false peer updates that arrive in the same second as
// a re-select install (disconnect→reconnect convergence).
var lastIGWInstallUnixNano atomic.Int64

func noteIGWInstalled() {
	lastIGWInstallUnixNano.Store(time.Now().UnixNano())
}

// IGWInstalledWithin reports whether an internet gateway was installed within d.
func IGWInstalledWithin(d time.Duration) bool {
	if d <= 0 {
		return false
	}
	ts := lastIGWInstallUnixNano.Load()
	if ts == 0 {
		return false
	}
	return time.Since(time.Unix(0, ts)) <= d
}

// igwSourceIP returns this host's overlay address on the network that owns the
// exit nexthop. With multiple networks on one utun, Darwin otherwise picks an
// arbitrary iface address as src (often the wrong network) and exit routing fails.
func igwSourceIP(gw net.IP) net.IP {
	if gw == nil {
		return nil
	}
	is4 := gw.To4() != nil
	for _, node := range config.GetNodes() {
		if !node.Connected {
			continue
		}
		if is4 {
			if node.Address.IP != nil && node.NetworkRange.IP != nil && node.NetworkRange.Contains(gw) {
				return node.Address.IP
			}
		} else if node.Address6.IP != nil && node.NetworkRange6.IP != nil && node.NetworkRange6.Contains(gw) {
			return node.Address6.IP
		}
	}
	return nil
}

// reapplyCachedEgressRoutes reinstalls specific egress CIDRs after IGW default
// routes are (re)installed so those prefixes keep winning over 0.0.0.0/0.
func reapplyCachedEgressRoutes() {
	hostID := config.Netclient().Host.ID.String()
	addrs, ok := cache.EgressRouteCache.Load(hostID)
	if !ok {
		return
	}
	cached, ok := addrs.([]ifaceAddress)
	if !ok || len(cached) == 0 {
		return
	}
	_ = SetRoutes(filterConflictingRoutes(cached))
	if IGWRoutingActive() {
		RefreshInternetGwHostPins()
	}
}

// FindInternetGwPeer picks the WireGuard peer that should carry internet-exit
// traffic. Prefers a peer advertising 0.0.0.0/0 or ::/0; falls back to a peer
// that includes the overlay nexthop. Skips Remove peers.
func FindInternetGwPeer(peers []wgtypes.PeerConfig, gw4, gw6 net.IP) (wgtypes.PeerConfig, bool) {
	var byNexthop wgtypes.PeerConfig
	foundNexthop := false
	for _, peer := range peers {
		if peer.Remove {
			continue
		}
		for _, peerIP := range peer.AllowedIPs {
			s := peerIP.String()
			if s == IPv4Network || s == IPv6Network {
				return peer, true
			}
			if foundNexthop {
				continue
			}
			if len(gw4) > 0 && peerIP.Contains(gw4) {
				byNexthop = peer
				foundNexthop = true
			} else if len(gw6) > 0 && peerIP.Contains(gw6) {
				byNexthop = peer
				foundNexthop = true
			}
		}
	}
	return byNexthop, foundNexthop
}

// IsZeroWGPublicKey reports whether publicKey is empty or the all-zero WireGuard key.
func IsZeroWGPublicKey(publicKey string) bool {
	if publicKey == "" {
		return true
	}
	k, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return true
	}
	var zero wgtypes.Key
	return k == zero
}

// NormalizeIGWNexthops splits DefaultGwIp / DefaultGwIp6 into family-correct nexthops.
// Legacy servers may place an IPv6 address in DefaultGwIp when the client has no EndpointIP.
func NormalizeIGWNexthops(gwIP, gwIP6 net.IP) (gw4, gw6 net.IP) {
	gw4, gw6 = gwIP, gwIP6
	if len(gw4) > 0 && gw4.To4() == nil {
		if len(gw6) == 0 {
			gw6 = gw4
		}
		gw4 = nil
	}
	if len(gw6) > 0 && gw6.To4() != nil {
		gw6 = nil
	}
	if len(gw4) == 0 {
		gw4 = nil
	}
	if len(gw6) == 0 {
		gw6 = nil
	}
	return gw4, gw6
}

var ErrPeerNotFound = fmt.Errorf("peer not found")

// InternetGwHostIPs returns underlay IPs that must stay reachable via the
// original LAN path when 0.0.0.0/0 is moved onto WireGuard (exit-node client).
// Without an OS pin, underlay traffic to the exit peer (UDP handshake and/or
// TCP uplink TLS) is routed into the tunnel and breaks. Collects HostPeers,
// endpoint cache, live GetPeer, and any TCP-proxy host IPs registered by the
// uplink client.
func InternetGwHostIPs(publicKey string) []net.IP {
	seen := make(map[string]struct{})
	var ips []net.IP
	add := func(ip net.IP) {
		if len(ip) == 0 || ip.IsUnspecified() {
			return
		}
		// net.IP.String() returns "<nil>" for some empty values; never pin that.
		s := ip.String()
		if s == "" || s == "<nil>" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		ips = append(ips, append(net.IP(nil), ip...))
	}

	if pk, err := wgtypes.ParseKey(publicKey); err == nil {
		if host := config.Netclient(); host != nil {
			for _, p := range host.HostPeers {
				if p.PublicKey != pk || p.Endpoint == nil {
					continue
				}
				add(p.Endpoint.IP)
			}
		}
	}
	// When TCP uplink is active, ignore private live/cache endpoints from
	// detection — divert and underlay pins must stay on HostPeers / TCP-proxy.
	tcpActive := activeRelayTCPUplink() != nil
	if peer, err := GetPeer(ncutils.GetInterfaceName(), publicKey); err == nil && peer.Endpoint != nil {
		if !tcpActive || !peer.Endpoint.IP.IsPrivate() {
			add(peer.Endpoint.IP)
		}
	}
	if ep, ok := GetBetterEndpoint(publicKey); ok && ep != nil {
		if !tcpActive || !ep.IP.IsPrivate() {
			add(ep.IP)
		}
	}
	tcpUplinkHostIPsMu.Lock()
	for _, ip := range tcpUplinkHostIPs {
		add(ip)
	}
	tcpUplinkHostIPsMu.Unlock()
	return ips
}

// NonExitPeerHostIPs returns underlay endpoints of WireGuard peers that are not
// the selected internet exit. When 0.0.0.0/0 is on the exit, UDP/ICMP to those
// peers would otherwise trombone through the tunnel. Includes:
//   - bypassed site-egress / CIDR gateway peers
//   - alternate internet-exit routing nodes (server keeps them as direct peers)
//
// Only the selected exit public key is skipped; its underlay is pinned via
// InternetGwHostIPs. Peers that still advertise a default route are still pinned
// so a mis-tagged alternate exit remains reachable on the LAN.
func NonExitPeerHostIPs(exitPublicKey string) []net.IP {
	seen := make(map[string]struct{})
	var ips []net.IP
	add := func(ip net.IP) {
		if len(ip) == 0 || ip.IsUnspecified() {
			return
		}
		s := ip.String()
		if s == "" || s == "<nil>" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		ips = append(ips, append(net.IP(nil), ip...))
	}

	var exitPK wgtypes.Key
	if exitPublicKey != "" {
		if pk, err := wgtypes.ParseKey(exitPublicKey); err == nil {
			exitPK = pk
		}
	}

	if host := config.Netclient(); host != nil {
		for _, p := range host.HostPeers {
			if p.Remove || p.Endpoint == nil || p.Endpoint.IP == nil {
				continue
			}
			if p.PublicKey == exitPK {
				continue
			}
			add(p.Endpoint.IP)
		}
	}
	if peers, err := GetPeersFromDevice(ncutils.GetInterfaceName()); err == nil {
		for _, p := range peers {
			if p.Endpoint == nil || p.Endpoint.IP == nil {
				continue
			}
			if p.PublicKey == exitPK {
				continue
			}
			add(p.Endpoint.IP)
		}
	}
	return ips
}

// IGWUnderlayPinIPs is the full set of host routes that must stay on the LAN
// path while an internet exit is active: the selected exit itself, every other
// direct peer (site egress + alternate exits), registered exit-probe public
// endpoints, and Netmaker control-plane (API / broker) IPs.
func IGWUnderlayPinIPs(exitPublicKey string) []net.IP {
	seen := make(map[string]struct{})
	var ips []net.IP
	addAll := func(list []net.IP) {
		for _, ip := range list {
			if len(ip) == 0 {
				continue
			}
			s := ip.String()
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			ips = append(ips, ip)
		}
	}
	addAll(InternetGwHostIPs(exitPublicKey))
	addAll(NonExitPeerHostIPs(exitPublicKey))
	addAll(exitNodeUnderlayPinIPs())
	addAll(config.ControlPlanePinIPs())
	return ips
}

// SyncControlPlaneUnderlayPins ensures control-plane IPs are available for
// underlay pinning. Prefer the startup/pull cache — never block SetInternetGw
// on a slow/broken DNS lookup or servers.json write (that delayed exit apply).
func SyncControlPlaneUnderlayPins() {
	if len(config.ControlPlanePinIPs()) > 0 {
		return
	}
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return
	}
	// Best-effort only; persistence is owned by daemon startup / pull.
	_ = config.RefreshControlPlaneEndpoints(server)
}

// CollectUnderlayPinIPs returns LAN host routes for the active exit (exit
// underlay plus every non-exit peer). Used when installing or tearing down pins.
func CollectUnderlayPinIPs() []net.IP {
	nc := config.Netclient()
	if nc == nil {
		return nil
	}
	gw4, gw6 := NormalizeIGWNexthops(nc.CurrGwNmIP, nc.CurrGwNmIP6)
	if igw, ok := FindInternetGwPeer(nc.HostPeers, gw4, gw6); ok {
		return IGWUnderlayPinIPs(igw.PublicKey.String())
	}
	return allKnownPeerUnderlayIPs()
}

func allKnownPeerUnderlayIPs() []net.IP {
	seen := make(map[string]struct{})
	var ips []net.IP
	add := func(ip net.IP) {
		if len(ip) == 0 || ip.IsUnspecified() {
			return
		}
		s := ip.String()
		if s == "" || s == "<nil>" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		ips = append(ips, append(net.IP(nil), ip...))
	}
	if host := config.Netclient(); host != nil {
		for _, p := range host.HostPeers {
			if p.Endpoint != nil {
				add(p.Endpoint.IP)
			}
		}
	}
	if peers, err := GetPeersFromDevice(ncutils.GetInterfaceName()); err == nil {
		for _, p := range peers {
			if p.Endpoint != nil {
				add(p.Endpoint.IP)
			}
		}
	}
	return ips
}

var (
	tcpUplinkHostIPsMu sync.Mutex
	tcpUplinkHostIPs   []net.IP

	exitNodeUnderlayPinIPsMu sync.Mutex
	exitNodeUnderlayPins     []net.IP
)

// SetTCPUplinkHostRouteIPs registers underlay IPs of the TCP proxy endpoint so
// Windows/Linux exit-node setup can pin them via the LAN gateway before
// 0.0.0.0/0 moves onto netmaker. Pass nil/empty to clear.
func SetTCPUplinkHostRouteIPs(ips []net.IP) {
	tcpUplinkHostIPsMu.Lock()
	defer tcpUplinkHostIPsMu.Unlock()
	if len(ips) == 0 {
		tcpUplinkHostIPs = nil
		return
	}
	cp := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if len(ip) == 0 || ip.IsUnspecified() || ip.String() == "<nil>" {
			continue
		}
		cp = append(cp, append(net.IP(nil), ip...))
	}
	tcpUplinkHostIPs = cp
}

// SetExitNodeUnderlayPinIPs registers public endpoints of internet exit nodes
// (AllowedEndpoints) so latency probes and WG to alternate exits stay on the
// LAN while 0.0.0.0/0 is on the selected exit. Pass nil/empty to clear.
func SetExitNodeUnderlayPinIPs(ips []net.IP) {
	exitNodeUnderlayPinIPsMu.Lock()
	defer exitNodeUnderlayPinIPsMu.Unlock()
	if len(ips) == 0 {
		exitNodeUnderlayPins = nil
		return
	}
	seen := make(map[string]struct{}, len(ips))
	cp := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if len(ip) == 0 || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		s := ip.String()
		if s == "" || s == "<nil>" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		cp = append(cp, append(net.IP(nil), ip...))
	}
	exitNodeUnderlayPins = cp
}

func exitNodeUnderlayPinIPs() []net.IP {
	exitNodeUnderlayPinIPsMu.Lock()
	defer exitNodeUnderlayPinIPsMu.Unlock()
	if len(exitNodeUnderlayPins) == 0 {
		return nil
	}
	out := make([]net.IP, len(exitNodeUnderlayPins))
	copy(out, exitNodeUnderlayPins)
	return out
}

// ShouldReplace - checks curr peers and incoming peers to see if the peers should be replaced
func ShouldReplace(incomingPeers []wgtypes.PeerConfig) bool {
	hostPeers := config.Netclient().HostPeers
	if len(incomingPeers) != len(hostPeers) {
		return true
	}

	hostpeerMap := make(map[string]struct{})
	for _, hostPeer := range hostPeers {
		hostpeerMap[hostPeer.PublicKey.String()] = struct{}{}
	}
	incomingPeerMap := make(map[string]struct{})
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

// peersConfigAsDiff returns cfg adjusted so that wgctrl does not replace all
// peers of the device at once. WGDEVICE_F_REPLACE_PEERS removes every peer
// first, which drops all sessions until a new handshake completes. When
// cfg.ReplacePeers is set, the peers on the device that are not in cfg.Peers are removed
// individually and the remaining peers get ReplaceAllowedIPs, so the device
// ends up as with a replace while current sessions survive, like wg syncconf.
// When cfg.ReplacePeers is not set, the peers are passed through unchanged.
// A nil device means the read failed; cfg is then passed through as well, so a
// replace still clears the list the way it does without the diff.
// cfg is not modified.
func peersConfigAsDiff(cfg wgtypes.Config, device map[string]wgtypes.Peer) wgtypes.Config {
	if device == nil {
		return cfg
	}
	replace := cfg.ReplacePeers
	cfg.ReplacePeers = false
	if !replace {
		return cfg
	}
	peers := make([]wgtypes.PeerConfig, 0, len(cfg.Peers))
	listed := make(map[string]struct{}, len(cfg.Peers))
	for _, peer := range cfg.Peers {
		listed[peer.PublicKey.String()] = struct{}{}
		if !peer.Remove {
			peer.ReplaceAllowedIPs = true
		}
		peers = append(peers, peer)
	}
	stale := make([]wgtypes.Key, 0, len(device))
	for key, dev := range device {
		if _, ok := listed[key]; !ok {
			stale = append(stale, dev.PublicKey)
		}
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i].String() < stale[j].String() })
	for _, key := range stale {
		peers = append(peers, wgtypes.PeerConfig{PublicKey: key, Remove: true})
	}
	if len(peers) == 0 {
		peers = nil
	}
	cfg.Peers = peers
	return cfg
}

// SetPeers - sets peers on netmaker WireGuard interface
func SetPeers(replace bool) error {
	wgMutex.Lock()
	defer wgMutex.Unlock()
	if !config.AnyNodeConnected() {
		GetInterface().Config.Peers = nil
		return apply(&wgtypes.Config{
			ReplacePeers: true,
			Peers:        nil,
		})
	}
	peers := config.HostPeersSnapshot()
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return errors.New("server config not found")
	}
	// Drop sticky LAN detections inside AllowedIPs/egress before reapplying
	// cache; this apply uses server-published HostPeers endpoints instead.
	DropMeshRoutedEndpointCache(HostPeerAllowedIPs())
	data := getHAEgressDataForProcessing(server.MetricsPort)
	// Relayed/auto-relayed peers are published with a nil endpoint so WireGuard
	// can learn the NAT mapping from the first handshake. Incremental peer
	// updates must not clear that learned address.
	devicePeers, err := GetPeersFromDevice(ncutils.GetInterfaceName())
	if err != nil {
		slog.Warn("could not read WireGuard peers, applying without the diff", "error", err)
	}
	for i := range peers {
		peer := peers[i]
		if peer.Endpoint != nil && (peer.Endpoint.IP == nil || peer.Endpoint.IP.IsUnspecified()) {
			peer.Endpoint = nil
		}
		if !replace && !peer.Remove {
			preserveLearnedEndpoint(&peer, devicePeers)
		}
		if !peer.Remove {
			_ = checkForBetterEndpoint(&peer)
			// set egress routes on correct peer
			_ = checkIfEgressHAPeer(&peer, data)
		}
		peers[i] = peer
	}

	// Preserve dynamically managed InstalledPSKs. Never inject PendingPSK.
	local := ""
	localPQC := false
	if nc := config.Netclient(); nc != nil {
		local = nc.PublicKey.String()
		localPQC = nc.EnablePQC
	}
	if m := pqc.GetManager(); m != nil {
		peers = m.MergePeersForConfigure(local, peers, replace)
	}
	if localPQC {
		peers = holdPQCPeersWithoutPSK(local, peers, replace, livePeers)
	}

	GetInterface().Config.Peers = peers
	// on freebsd, calling wgcltl.Client.ConfigureDevice() with []Peers{} causes an ioctl error --> ioctl: bad address
	if len(peers) == 0 {
		peers = nil
	}
	config := peersConfigAsDiff(wgtypes.Config{
		ReplacePeers: replace,
		Peers:        peers,
	}, devicePeers)
	return apply(&config)
}

// preserveLearnedEndpoint keeps the live WireGuard endpoint when the server
// omitted one (typical for relayed peers behind NAT). Re-applying a nil
// endpoint on incremental updates clears that mapping and causes a temporary
// outage until the next handshake.
func preserveLearnedEndpoint(peer *wgtypes.PeerConfig, live map[string]wgtypes.Peer) {
	if peer == nil || peer.Remove || len(live) == 0 {
		return
	}
	if hasExplicitEndpoint(peer.Endpoint) {
		return
	}
	lp, ok := live[peer.PublicKey.String()]
	if !ok || !hasExplicitEndpoint(lp.Endpoint) {
		peer.Endpoint = nil
		return
	}
	ep := *lp.Endpoint
	peer.Endpoint = &ep
}

func hasExplicitEndpoint(ep *net.UDPAddr) bool {
	return ep != nil && ep.IP != nil && !ep.IP.IsUnspecified()
}

// == private ==

// UpdatePeer replaces a wireguard peer
// temporarily making public func to pass staticchecks
// this function will be required in future when update node on server is refactored
func UpdatePeer(p *wgtypes.PeerConfig) error {
	wgMutex.Lock()
	defer wgMutex.Unlock()
	return updatePeerUnlocked(p)
}

func updatePeerUnlocked(p *wgtypes.PeerConfig) error {
	config := wgtypes.Config{
		Peers:        []wgtypes.PeerConfig{*p},
		ReplacePeers: false,
	}
	return apply(&config)
}

func apply(c *wgtypes.Config) error {
	slog.Debug("applying wireguard config")
	wg, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("wgctrl %w", err)
	}
	defer wg.Close()

	return wg.ConfigureDevice(ncutils.GetInterfaceName(), *c)
}

// returns if better endpoint has been calculated for this peer already
// if so sets it and returns true
func checkForBetterEndpoint(peer *wgtypes.PeerConfig) bool {
	if peer == nil {
		return false
	}
	if ShouldSkipEndpointDetection(peer.PublicKey.String()) {
		return false
	}
	if endpoint, ok := cache.EndpointCache.Load(peer.PublicKey.String()); ok && endpoint != nil {
		var cacheEndpoint cache.EndpointCacheValue
		cacheEndpoint, ok = endpoint.(cache.EndpointCacheValue)
		if !ok {
			return false
		}
		// Drop sticky false-positives: VPC/LAN IPs reachable only via egress
		// must not replace the server-published underlay.
		if cacheEndpoint.Endpoint != nil &&
			IsMeshRoutedEndpointIP(cacheEndpoint.Endpoint.IP, HostPeerAllowedIPs()) {
			cache.EndpointCache.Delete(peer.PublicKey.String())
			return false
		}
		peer.Endpoint = cacheEndpoint.Endpoint
		return true
	}
	return false
}

func GetBetterEndpoint(peerKey string) (*net.UDPAddr, bool) {
	if endpoint, ok := cache.EndpointCache.Load(peerKey); ok && endpoint != nil {
		var cacheEndpoint cache.EndpointCacheValue
		cacheEndpoint, ok = endpoint.(cache.EndpointCacheValue)
		if ok {
			return cacheEndpoint.Endpoint, ok
		}
	}
	return nil, false
}

// RestoreHostPeerEndpoint resets the live WG peer endpoint to the given
// host:port (typically the server-published HostPeers underlay address) so
// TCP-uplink divert keys stay aligned after endpoint detection.
func RestoreHostPeerEndpoint(endpoint string) {
	if endpoint == "" {
		return
	}
	udpAddr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil || udpAddr == nil || udpAddr.IP == nil {
		return
	}
	host := config.Netclient()
	if host == nil {
		return
	}
	for _, p := range host.HostPeers {
		if p.Remove || p.Endpoint == nil || p.Endpoint.String() != endpoint {
			continue
		}
		_ = UpdatePeer(&wgtypes.PeerConfig{
			PublicKey:                   p.PublicKey,
			Endpoint:                    udpAddr,
			AllowedIPs:                  p.AllowedIPs,
			PersistentKeepaliveInterval: p.PersistentKeepaliveInterval,
			ReplaceAllowedIPs:           true,
			UpdateOnly:                  true,
		})
		cache.EndpointCache.Delete(p.PublicKey.String())
		return
	}
}

// EndpointDetectedAlready - checks if better endpoint has been detected already
func EndpointDetectedAlready(peerPubKey string) bool {
	if endpoint, ok := cache.EndpointCache.Load(peerPubKey); ok && endpoint != nil {
		return true
	}
	return false
}

// ShouldSkipAllEndpointDetection reports whether private-LAN endpoint probing
// must be skipped for every peer. While an internet exit is selected (CurrGw
// set or any peer advertises 0.0.0.0/0 / ::/0), probing private iface IPs from
// HostNetworkInfo false-positives peers that share the exit's VPC/LAN and can
// rewrite underlay endpoints to unreachable 10.x addresses.
func ShouldSkipAllEndpointDetection() bool {
	if IGWRoutingActive() {
		return true
	}
	host := config.Netclient()
	if host == nil {
		return false
	}
	for _, p := range host.HostPeers {
		if p.Remove {
			continue
		}
		for _, a := range p.AllowedIPs {
			s := a.String()
			if s == IPv4Network || s == IPv6Network {
				return true
			}
		}
	}
	return false
}

// ShouldSkipEndpointDetection returns true for peers that must keep their
// server-published underlay endpoint: internet-exit peers (0.0.0.0/0 / ::/0)
// and the active TCP-uplink relay. Endpoint detection often picks private
// 10.x addresses that break TCP divert and blackhole UDP after IGW install.
// Also true for every peer while ShouldSkipAllEndpointDetection is set.
func ShouldSkipEndpointDetection(peerPubKey string) bool {
	if ShouldSkipAllEndpointDetection() {
		return true
	}
	if peerPubKey == "" {
		return false
	}
	host := config.Netclient()
	if host == nil {
		return false
	}
	pk, err := wgtypes.ParseKey(peerPubKey)
	if err != nil {
		return false
	}
	for _, p := range host.HostPeers {
		if p.PublicKey != pk || p.Remove {
			continue
		}
		for _, a := range p.AllowedIPs {
			s := a.String()
			if s == IPv4Network || s == IPv6Network {
				return true
			}
		}
	}
	if ep := clientRelayEndpoint(); ep != "" {
		for _, p := range host.HostPeers {
			if p.PublicKey == pk && p.Endpoint != nil && p.Endpoint.String() == ep {
				return true
			}
		}
	}
	return false
}

func GetPeersFromDevice(ifaceName string) (map[string]wgtypes.Peer, error) {
	peerMap := make(map[string]wgtypes.Peer)
	wg, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer func() {
		err = wg.Close()
		if err != nil {
			logger.Log(0, "got error while closing wgctl: ", err.Error())
		}
	}()
	wgDevice, err := wg.Device(ifaceName)
	if err != nil {
		return nil, err
	}
	for _, peer := range wgDevice.Peers {
		peerMap[peer.PublicKey.String()] = peer
	}
	return peerMap, nil
}

// GetPeer - gets the peerinfo from the wg interface
func GetPeer(ifaceName, peerPubKey string) (wgtypes.Peer, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return wgtypes.Peer{}, err
	}
	defer func() {
		err = wg.Close()
		if err != nil {
			logger.Log(0, "got error while closing wgctl: ", err.Error())
		}
	}()
	wgDevice, err := wg.Device(ifaceName)
	if err != nil {
		return wgtypes.Peer{}, err
	}
	for _, peer := range wgDevice.Peers {
		if peer.PublicKey.String() == peerPubKey {
			return peer, nil
		}
	}
	return wgtypes.Peer{}, ErrPeerNotFound
}

// GetOriginalDefaulGw - fetches system's original default gw
func GetOriginalDefaulGw() (gwIP net.IP, err error) {
	gwIP = config.Netclient().OriginalDefaultGatewayIp
	if gwIP.String() == "" {
		gwIP, err = GetDefaultGatewayIp()
	}
	return
}

// GetIPNetfromIp - converts ip into ipnet based network class
func GetIPNetfromIp(ip net.IP) (ipCidr *net.IPNet) {
	if ipv4 := ip.To4(); ipv4 != nil {
		_, ipCidr, _ = net.ParseCIDR(fmt.Sprintf("%s/32", ipv4.String()))

	} else {
		_, ipCidr, _ = net.ParseCIDR(fmt.Sprintf("%s/128", ipv4.String()))
	}
	return
}
