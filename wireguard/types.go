package wireguard

import (
	"fmt"
	"net"
	"sort"
	"sync"

	"github.com/gravitl/netclient/cache"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// NCIface - represents a Netclient network interface
type NCIface struct {
	Iface       netIface
	Name        string
	Addresses   []ifaceAddress
	MTU         int
	Config      wgtypes.Config
	IsTestIface bool
}

var netmaker NCIface
var wgMutex = sync.Mutex{} // used to mutex functions of the interface

// NewNCIFace - creates a new Netclient interface in memory
func NewNCIface(host *config.Config, nodes config.NodeMap) *NCIface {
	firewallMark := host.FwMark
	var peers []wgtypes.PeerConfig
	if anyNodeConnected(nodes) {
		peers = config.Netclient().HostPeers
	}
	// on freebsd, calling wgcltl.Client.ConfigureDevice() with []Peers{} causes an ioctl error --> ioctl: bad address
	if len(peers) == 0 {
		peers = nil
	}
	addrs := []ifaceAddress{}
	for _, node := range nodes {
		if !node.Connected {
			continue
		}
		if node.Address.IP != nil {
			addrs = append(addrs, ifaceAddress{
				IP:      node.Address.IP,
				Network: node.NetworkRange,
			})
		}
		if node.Address6.IP != nil {
			addrs = append(addrs, ifaceAddress{
				IP:      node.Address6.IP,
				Network: node.NetworkRange6,
			})
		}

	}
	iface := netmaker.Iface // store current iface cfg before it gets overwritten
	netmaker = NCIface{
		Name:      ncutils.GetInterfaceName(),
		MTU:       host.MTU,
		Iface:     iface,
		Addresses: addrs,
		Config: wgtypes.Config{
			PrivateKey:   &host.PrivateKey,
			FirewallMark: &firewallMark,
			ListenPort:   &host.ListenPort,
			ReplacePeers: true,
			Peers:        cleanUpPeers(peers),
		},
	}
	return &netmaker
}

// EnsureConfigured creates the netmaker adapter when it is missing, then
// applies addresses/MTU/device config. Connect used to Configure first; on
// Windows a missing WireGuardNT device left Connected=true in the UI while
// DNS/WFP failed with "address is not valid" / "device file does not exist".
//
// Never Create as a blanket Configure fallback: on Linux Create deletes and
// re-adds the link, so a transient Configure failure must not tear down a
// live adapter.
func EnsureConfigured() error {
	nc := NewNCIface(config.Netclient(), config.GetNodes())
	name := ncutils.GetInterfaceName()
	if !IfaceExists(name) {
		slog.Info("netmaker iface missing; creating before configure", "iface", name)
		if err := nc.Create(); err != nil {
			return err
		}
	}
	if err := nc.Configure(); err != nil {
		// Race: iface vanished between the check and Configure — then create.
		if !IfaceExists(name) {
			slog.Warn("configure failed and iface missing; creating", "error", err)
			if createErr := nc.Create(); createErr != nil {
				return fmt.Errorf("configure netmaker iface: %w (create: %v)", err, createErr)
			}
			if cfgErr := nc.Configure(); cfgErr != nil {
				return fmt.Errorf("configure netmaker iface after create: %w", cfgErr)
			}
			return nil
		}
		return fmt.Errorf("configure netmaker iface: %w", err)
	}
	return nil
}

// EnsureNodeAddrs re-applies interface addresses when the live set does not
// match connected nodes (missing or stale). NewNCIface only takes addresses
// from connected nodes, so a startup where the node map is still empty (failed
// Pull) leaves the interface unaddressed; nodes then arrive over MQ with
// nothing to re-configure the interface. An unaddressed interface drops every
// packet while routes and DNS still read as correctly configured, which is
// indistinguishable from a dead exit node. Stale addresses after disconnect
// leave proto-kernel overlay routes (e.g. 100.x.0.0/24 scope link) behind.
func EnsureNodeAddrs() bool {
	nodes := config.GetNodes()
	want := make([]net.IP, 0)
	wantSet := make(map[string]struct{})
	for _, node := range nodes {
		if !node.Connected {
			continue
		}
		if node.Address.IP != nil {
			want = append(want, node.Address.IP)
			wantSet[node.Address.IP.String()] = struct{}{}
		}
		if node.Address6.IP != nil {
			want = append(want, node.Address6.IP)
			wantSet[node.Address6.IP.String()] = struct{}{}
		}
	}
	live, err := liveIfaceIPs()
	if err != nil {
		if len(want) == 0 {
			return false
		}
		// Transient iface.Addrs() failures while the adapter exists must not
		// report repaired — MQ treats that as forceIGW and flaps exit routes.
		if IfaceExists(ncutils.GetInterfaceName()) {
			slog.Warn("could not read netmaker interface addresses", "error", err)
			return false
		}
		// Missing adapter: Create+Configure so connect after reset does not
		// leave Connected=true with no device (common on Windows first bring-up).
		slog.Warn("could not read netmaker interface addresses; ensuring iface", "error", err)
		logger.Log(0, fmt.Sprintf("netmaker interface missing with %d connected addr(s); creating", len(want)))
		if err := EnsureConfigured(); err != nil {
			slog.Error("failed to create/configure netmaker interface", "error", err)
			return false
		}
		InvalidateEgressRouteCache()
		return true
	}
	var missing []string
	for _, ip := range want {
		found := false
		for _, l := range live {
			if l.Equal(ip) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, ip.String())
		}
	}
	stale := staleOverlayAddrs(live, wantSet)
	if len(missing) == 0 && len(stale) == 0 {
		return false
	}
	logger.Log(0, fmt.Sprintf("netmaker interface address sync missing=%v stale=%v; re-applying", missing, stale))
	if err := EnsureConfigured(); err != nil {
		slog.Error("failed to re-apply netmaker interface addresses", "error", err)
		return false
	}
	// ApplyAddrs wiped OS egress routes; drop iface-address cache so the next
	// SetEgressRoutes cannot early-return as "unchanged".
	InvalidateEgressRouteCache()
	return true
}

// staleOverlayAddrs returns live global-unicast IPs not in wantSet. Skips
// kernel-managed link-local/loopback (e.g. Darwin utun fe80::) — treating those
// as stale caused Configure() on every peer update; the OS puts fe80:: back.
func staleOverlayAddrs(live []net.IP, wantSet map[string]struct{}) []string {
	var stale []string
	for _, l := range live {
		// Explicit link-local/loopback skip: some Go builds treat fe80:: as
		// IsGlobalUnicast, which forced Configure() on every EnsureNodeAddrs.
		if !l.IsGlobalUnicast() || l.IsLinkLocalUnicast() || l.IsLoopback() {
			continue
		}
		if _, ok := wantSet[l.String()]; !ok {
			stale = append(stale, l.String())
		}
	}
	return stale
}

// ifaceHasSourceAddr reports whether the netmaker interface carries an address
// that tunnel traffic can be sourced from. Link-local and loopback addresses do
// not count: they cannot originate overlay packets.
func ifaceHasSourceAddr() bool {
	ips, err := liveIfaceIPs()
	if err != nil {
		// Cannot tell — never manufacture a verdict out of a failed lookup.
		return true
	}
	return anySourceAddr(ips)
}

// anySourceAddr reports whether any address can originate overlay traffic.
func anySourceAddr(ips []net.IP) bool {
	for _, ip := range ips {
		if ip.IsGlobalUnicast() {
			return true
		}
	}
	return false
}

func liveIfaceIPs() ([]net.IP, error) {
	iface, err := net.InterfaceByName(ncutils.GetInterfaceName())
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			ips = append(ips, v.IP)
		case *net.IPAddr:
			ips = append(ips, v.IP)
		}
	}
	return ips, nil
}

func anyNodeConnected(nodes config.NodeMap) bool {
	for _, node := range nodes {
		if node.Connected {
			return true
		}
	}
	return false
}

func cleanUpPeers(peers []wgtypes.PeerConfig) []wgtypes.PeerConfig {
	for i, peer := range peers {
		if peer.Endpoint != nil && peer.Endpoint.IP == nil {
			peers[i].Endpoint = nil
		}
	}
	return peers
}

// EgressRouteMetric is the default OS route metric for egress CIDRs when the
// server does not supply one (matches historical Linux behavior).
const EgressRouteMetric = 256

// ifaceAddress - interface parsed address
type ifaceAddress struct {
	GwIP     net.IP
	IP       net.IP
	Network  net.IPNet
	AddRoute bool
	Metric   uint32
}

// egressMetric returns a usable route metric (1–998 from server, else default).
func egressMetric(m uint32) uint32 {
	if m > 0 && m < 999 {
		return m
	}
	return EgressRouteMetric
}

// Close closes a netclient interface
//func (n *NCIface) Close() error {
//	wgMutex.Lock()
//	defer wgMutex.Unlock()
//	return n.Close()
//}

// Configure applies configuration to netmaker wireguard interface
func (n *NCIface) Configure() error {
	wgMutex.Lock()
	defer wgMutex.Unlock()
	logger.Log(0, "adding addresses to netmaker interface")
	if err := n.ApplyAddrs(); err != nil {
		return err
	}
	if err := n.SetMTU(); err != nil {
		return fmt.Errorf("Configure set MTU %w", err)
	}
	devicePeers, err := GetPeersFromDevice(ncutils.GetInterfaceName())
	if err != nil {
		slog.Warn("could not read WireGuard peers, applying without the diff", "error", err)
	}
	cfg := peersConfigAsDiff(n.Config, devicePeers)
	if err := apply(&cfg); err != nil {
		return err
	}
	return nil
}

func RemoveEgressRoutes() {
	wgMutex.Lock()
	defer wgMutex.Unlock()
	key := config.Netclient().Host.ID.String()
	if addrs, ok := cache.EgressRouteCache.Load(key); ok {
		RemoveRoutes(addrs.([]ifaceAddress))
	}
	cache.EgressRouteCache.Delete(key)
}

// ClearEgressOnSessionRelease clears site-egress for Desktop quit/logout.
// Uses RemoveEgressRoutes as-is, drops the models cache, then on Windows
// sweeps leftover non-default routes when nothing is connected (ApplyAddrs
// does not wipe routes the way Linux does; never sweep while connected —
// WG AllowedIPs also appear as forward routes).
func ClearEgressOnSessionRelease() {
	clearEgressForTeardown(false)
}

// ClearEgressOnDaemonShutdown clears site-egress before headless service stop
// or in-process daemon reset closes the iface. Always orphan-sweeps on Windows:
// Connected flags are often still true at shutdown, and peer routes go away
// with the adapter Close that follows.
func ClearEgressOnDaemonShutdown() {
	clearEgressForTeardown(true)
}

func clearEgressForTeardown(forceOrphan bool) {
	RemoveEgressRoutes()
	SetEgressRoutesInCache(nil)
	if forceOrphan || !config.AnyNodeConnected() {
		removeOrphanEgressRoutes()
	}
}

// InvalidateEgressRouteCache clears iface-address egress entries so
// SetEgressRoutes cannot no-op after ApplyAddrs wiped OS routes. Does not
// touch models egress cache or internet-exit routes. Never reassigns the
// package-level sync.Map.
func InvalidateEgressRouteCache() {
	wgMutex.Lock()
	defer wgMutex.Unlock()
	invalidateEgressRouteCacheLocked()
}

func invalidateEgressRouteCacheLocked() {
	cache.EgressRouteCache.Range(func(key, _ any) bool {
		cache.EgressRouteCache.Delete(key)
		return true
	})
}

// IsNetworkPresentOnLocalInterface checks whether the given network overlaps
// with any address already assigned to a local network interface (excluding
// the netmaker WG interface). Overlap means the egress network contains a
// local interface IP, which would cause a routing conflict.
func IsNetworkPresentOnLocalInterface(network net.IPNet) bool {
	ncIfaceName := ncutils.GetInterfaceName()
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	netOnes, netBits := network.Mask.Size()
	for _, iface := range ifaces {
		if iface.Name == ncIfaceName {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			localOnes, localBits := ipNet.Mask.Size()
			if localOnes == netOnes &&
				localBits == netBits &&
				ipNet.IP.Mask(ipNet.Mask).Equal(network.IP.Mask(network.Mask)) {
				return true
			}
		}
	}
	return false
}

func filterConflictingRoutes(addrs []ifaceAddress) []ifaceAddress {
	filtered := make([]ifaceAddress, 0, len(addrs))
	for _, addr := range addrs {
		if addr.Network.IP != nil && IsNetworkPresentOnLocalInterface(addr.Network) {
			slog.Warn("skipping egress route that conflicts with local interface address",
				"network", addr.Network.String())
			continue
		}
		filtered = append(filtered, addr)
	}
	return filtered
}

func SetEgressRoutes(egressRoutes []models.EgressNetworkRoutes) {
	wgMutex.Lock()
	defer wgMutex.Unlock()
	setEgressRoutesLocked(egressRoutes)
}

// setEgressRoutesLocked installs egress routes. Caller must hold wgMutex.
func setEgressRoutesLocked(egressRoutes []models.EgressNetworkRoutes) {
	addrs := filterConflictingRoutes(buildEgressIfaceAddresses(egressRoutes, len(config.GetNodes())))
	key := config.Netclient().Host.ID.String()

	// Skip remove+re-add when unchanged — peer updates must not churn OS
	// routes (brief egress gap) if the set is identical.
	if prev, ok := cache.EgressRouteCache.Load(key); ok {
		if checkEgressRoutes(addrs, prev.([]ifaceAddress)) {
			return
		}
		RemoveRoutes(prev.([]ifaceAddress))
	}
	if err := SetRoutes(addrs); err == nil {
		cache.EgressRouteCache.Store(key, addrs)
	}
}

// buildEgressIfaceAddresses maps server egress routes into iface addresses.
// nodeCount==1 → on-link (Network+Metric only). nodeCount>1 → Src=NodeAddr, Gw=EgressGwAddr.
func buildEgressIfaceAddresses(egressRoutes []models.EgressNetworkRoutes, nodeCount int) []ifaceAddress {
	addrs := []ifaceAddress{}
	for _, egressRoute := range egressRoutes {
		for _, egressRange := range egressRoute.EgressRangesWithMetric {
			egressRangeIPNet := config.ToIPNet(egressRange.Network)
			if egressRange.Nat && egressRange.Mode == schema.VirtualNAT && egressRange.VirtualNetwork != "" {
				egressRangeIPNet = config.ToIPNet(egressRange.VirtualNetwork)
			}
			if egressRangeIPNet.IP == nil {
				continue
			}
			if nodeCount == 1 {
				addrs = append(addrs, ifaceAddress{
					Network: egressRangeIPNet,
					Metric:  egressRange.RouteMetric,
				})
				continue
			}
			if egressRangeIPNet.IP.To4() != nil && egressRoute.NodeAddr.IP != nil {
				addrs = append(addrs, ifaceAddress{
					GwIP:    egressRoute.EgressGwAddr.IP,
					IP:      egressRoute.NodeAddr.IP,
					Network: egressRangeIPNet,
					Metric:  egressRange.RouteMetric,
				})
			}
			if egressRangeIPNet.IP.To4() == nil && egressRoute.NodeAddr6.IP != nil {
				addrs = append(addrs, ifaceAddress{
					GwIP:    egressRoute.EgressGwAddr6.IP,
					IP:      egressRoute.NodeAddr6.IP,
					Network: egressRangeIPNet,
					Metric:  egressRange.RouteMetric,
				})
			}
		}
	}

	// Ensure unique metrics for routes with the same network
	networkGroups := make(map[string][]int)
	for i, addr := range addrs {
		networkKey := addr.Network.String()
		networkGroups[networkKey] = append(networkGroups[networkKey], i)
	}
	for _, indices := range networkGroups {
		if len(indices) <= 1 {
			continue
		}
		sort.Slice(indices, func(i, j int) bool {
			return addrs[indices[i]].Metric < addrs[indices[j]].Metric
		})
		for i := 1; i < len(indices); i++ {
			prevIdx := indices[i-1]
			currIdx := indices[i]
			if addrs[currIdx].Metric <= addrs[prevIdx].Metric {
				addrs[currIdx].Metric = addrs[prevIdx].Metric + 1
			}
		}
	}
	return addrs
}

func SetRoutesFromCache() {
	// Prefer rebuilding from the models cache so route shape matches current
	// GetNodes() (single-network linux entries omit IP/GwIP and are skipped once
	// a second network is joined). Clear the iface-address cache first: after
	// ApplyAddrs wiped OS routes, same computed addrs would no-op in SetEgressRoutes.
	// Never reassign the package-level sync.Map — keyed Delete under wgMutex.
	if routes := GetEgressRoutesFromCache(); len(routes) > 0 {
		wgMutex.Lock()
		invalidateEgressRouteCacheLocked()
		setEgressRoutesLocked(routes)
		wgMutex.Unlock()
	} else if addrs1, ok := cache.EgressRouteCache.Load(config.Netclient().Host.ID.String()); ok {
		SetRoutes(filterConflictingRoutes(addrs1.([]ifaceAddress)))
	}
	//inetGW route — only when monitor thinks routes are missing (iface recreate
	// must call ReapplyInternetGwAfterIfaceRecreate instead; IsCurrentIGW stays
	// true across Close even though OS routes are gone).
	gw4, gw6 := NormalizeIGWNexthops(config.Netclient().CurrGwNmIP, config.Netclient().CurrGwNmIP6)
	if gw4 != nil || gw6 != nil {
		if !GetIGWMonitor().IsCurrentIGW(gw4, gw6) {
			ReapplyInternetGw(gw4, gw6)
		}
	}
}

// ReapplyInternetGwAfterIfaceRecreate reinstalls OS default routes for an active
// exit nexthop after the netmaker iface was torn down. Closing the iface drops
// those routes while IGWMonitor may still report IsCurrentIGW=true, so callers
// must not gate on IsCurrentIGW.
func ReapplyInternetGwAfterIfaceRecreate() {
	gw4, gw6 := NormalizeIGWNexthops(config.Netclient().CurrGwNmIP, config.Netclient().CurrGwNmIP6)
	if gw4 == nil && gw6 == nil {
		return
	}
	ReapplyInternetGw(gw4, gw6)
}

// EnsureInternetGwRoutesAfterIfaceChange re-adds OS exit half-defaults when
// CurrGw is still set after an iface rebuild (e.g. connecting a second network).
// Unlike ReapplyInternetGwAfterIfaceRecreate it does not Restore first — on
// Darwin, Restore clears OriginalDefaultGatewayIp and Set can fail mid-connect
// with "failed to get current gateway", leaving CurrGw set but no routes.
func EnsureInternetGwRoutesAfterIfaceChange() {
	gw4, gw6 := NormalizeIGWNexthops(config.Netclient().CurrGwNmIP, config.Netclient().CurrGwNmIP6)
	if gw4 == nil && gw6 == nil {
		return
	}
	igw, ok := FindInternetGwPeer(config.Netclient().HostPeers, gw4, gw6)
	if !ok {
		slog.Warn("exit peer not found; OS default routes not ensured after iface change",
			"gw4", gw4, "gw6", gw6)
		return
	}
	if err := SetInternetGw(igw.PublicKey.String(), gw4, gw6); err != nil {
		slog.Warn("soft exit route ensure failed; falling back to full reapply", "error", err)
		ReapplyInternetGw(gw4, gw6)
	}
}

// ReapplyInternetGw restores then sets the host default route via the exit peer.
func ReapplyInternetGw(gw4, gw6 net.IP) {
	igw, ok := FindInternetGwPeer(config.Netclient().HostPeers, gw4, gw6)
	if !ok {
		slog.Warn("exit peer not found; OS default routes not restored",
			"gw4", gw4, "gw6", gw6)
		return
	}
	_ = RestoreInternetGw()
	if err := SetInternetGw(igw.PublicKey.String(), gw4, gw6); err != nil {
		slog.Error("failed to reapply internet gateway routes", "error", err)
	}
}

// RefreshInternetGwHostPins adds LAN underlay pins for the selected exit and
// every other direct peer (site egress + alternate internet exits) when
// internet-exit routing is already active. Needed so newly advertised peer
// endpoints are not swallowed by 0.0.0.0/0. Does not move 0.0.0.0/0.
func RefreshInternetGwHostPins() {
	gw4, gw6 := NormalizeIGWNexthops(config.Netclient().CurrGwNmIP, config.Netclient().CurrGwNmIP6)
	if gw4 == nil && gw6 == nil {
		return
	}
	igw, ok := FindInternetGwPeer(config.Netclient().HostPeers, gw4, gw6)
	if !ok {
		return
	}
	SyncControlPlaneUnderlayPins()
	pinInternetGwHostRoutes(igw.PublicKey.String())
}

// checkEgressRoutes reports whether two egress iface-address sets are equal
// (network, metric, src IP, gateway). Sorts copies so callers' slices are unchanged.
func checkEgressRoutes(addrs, addrs1 []ifaceAddress) bool {
	if len(addrs) != len(addrs1) {
		return false
	}
	a := append([]ifaceAddress(nil), addrs...)
	b := append([]ifaceAddress(nil), addrs1...)
	sort.Slice(a, func(i, j int) bool { return egressAddrSortKey(a[i]) < egressAddrSortKey(a[j]) })
	sort.Slice(b, func(i, j int) bool { return egressAddrSortKey(b[i]) < egressAddrSortKey(b[j]) })
	for i := range a {
		if a[i].Network.String() != b[i].Network.String() ||
			a[i].Metric != b[i].Metric ||
			!ipEqual(a[i].IP, b[i].IP) ||
			!ipEqual(a[i].GwIP, b[i].GwIP) {
			return false
		}
	}
	return true
}

func egressAddrSortKey(a ifaceAddress) string {
	return a.Network.String() + "|" + ipString(a.IP) + "|" + ipString(a.GwIP)
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func GetInterface() *NCIface {
	return &netmaker
}

// NCIface.UpdatePeer - Updates Peers from provided PeerConfig
func (n *NCIface) UpdatePeer(p wgtypes.PeerConfig) {
	peers := []wgtypes.PeerConfig{}
	peers = append(peers, p)
	n.Config.ReplacePeers = false
	n.Config.Peers = peers
	apply(&n.Config)
}

// == private ==
type netIface interface {
	Close() error
}
