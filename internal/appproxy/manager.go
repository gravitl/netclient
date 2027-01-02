package appproxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	proxy "github.com/gravitl/proxy/appproxy"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/tun"
)

const listenPort = 11080

type netRuntime struct {
	network string
	nodeID  string
	rt      *proxy.Runtime
	rev     uint64
	client  bool
	gateway bool
}

var (
	mu         sync.Mutex
	runtimes   = map[string]*netRuntime{}
	assign     []models.AppProxyAssignment
	needClient atomic.Bool
	replyTUN   tun.Device
	replySink  *proxy.ChanSink
	replyOnce  sync.Once
	revision   uint64
)

// NeedsUserspaceWG is true when this host consumes App Proxy traffic.
func NeedsUserspaceWG() bool {
	return needClient.Load()
}

// SetAssignments stores the latest server publication.
func SetAssignments(in []models.AppProxyAssignment) {
	slog.Debug("appproxy set assignments", "count", len(in))
	mu.Lock()
	assign = append([]models.AppProxyAssignment(nil), in...)
	mu.Unlock()
	RefreshNeedClient()
}

// Assignments returns a copy of the last publication.
func Assignments() []models.AppProxyAssignment {
	mu.Lock()
	defer mu.Unlock()
	return append([]models.AppProxyAssignment(nil), assign...)
}

// RefreshNeedClient updates userspace WG requirement from assignments and connected nodes.
func RefreshNeedClient() {
	mu.Lock()
	list := append([]models.AppProxyAssignment(nil), assign...)
	mu.Unlock()
	nodes := config.GetNodes()
	needed := false
	for _, a := range list {
		node, ok := nodes[a.Network]
		if !ok || !node.Connected {
			slog.Debug("appproxy refresh need client skip", "network", a.Network, "present", ok, "connected", node.Connected)
			continue
		}
		if assignmentConsumes(a, node) {
			needed = true
			break
		}
	}
	needClient.Store(needed)
	slog.Debug("appproxy refresh need client", "assignments", len(list), "needed", needed)
}

func startReplyWriter(dev tun.Device) {
	mu.Lock()
	replyTUN = dev
	if replySink == nil {
		replySink = proxy.NewChanSink(256)
	}
	sink := replySink
	mu.Unlock()
	replyOnce.Do(func() {
		go func() {
			for pkt := range sink.C() {
				mu.Lock()
				dev := replyTUN
				mu.Unlock()
				if dev == nil || len(pkt) == 0 {
					continue
				}
				buf := make([]byte, tunOffset+len(pkt))
				copy(buf[tunOffset:], pkt)
				_, _ = dev.Write(buf, tunOffset)
			}
		}()
	})
}

// InjectPacket classifies a TUN packet across network runtimes.
func InjectPacket(pkt []byte) proxy.PacketDecision {
	mu.Lock()
	list := make([]*proxy.Runtime, 0, len(runtimes))
	for _, n := range runtimes {
		if n.client && n.rt != nil {
			list = append(list, n.rt)
		}
	}
	mu.Unlock()
	decision := proxy.PacketPassThrough
	for _, rt := range list {
		switch rt.InjectPacket(pkt) {
		case proxy.PacketDropped:
			return proxy.PacketDropped
		case proxy.PacketConsumed:
			decision = proxy.PacketConsumed
		}
	}
	return decision
}

// Resolve tries each client runtime. Miss leaves ordinary DNS unchanged.
func Resolve(hostname string, qtype proxy.RecordType) (proxy.ResolveResult, error) {
	mu.Lock()
	list := make([]*netRuntime, 0, len(runtimes))
	for _, n := range runtimes {
		if n.client {
			list = append(list, n)
		}
	}
	mu.Unlock()
	var matched *proxy.ResolveResult
	var matchedErr error
	hits := 0
	for _, n := range list {
		node, ok := config.GetNodes()[n.network]
		if !ok {
			continue
		}
		res, err := n.rt.ResolveSynthetic(proxy.ResolveRequest{
			Scope:    scopeFor(node),
			Hostname: hostname,
			Type:     qtype,
		})
		if res.Kind == proxy.ResolveMiss {
			continue
		}
		hits++
		matched = &res
		matchedErr = err
	}
	if hits == 0 {
		slog.Debug("appproxy resolve miss", "hostname", hostname, "runtimes", len(list))
		return proxy.ResolveResult{Kind: proxy.ResolveMiss}, nil
	}
	if hits > 1 {
		return proxy.ResolveResult{Kind: proxy.ResolveMatchedFailure, Reason: "ambiguous_network"}, proxy.ErrAmbiguousPolicy
	}
	return *matched, matchedErr
}

func scopeFor(node config.Node) proxy.Scope {
	tenant := ""
	device := node.HostID.String()
	if h := config.Netclient(); h != nil {
		tenant = h.TenantID
		if h.ID.String() != "" {
			device = h.ID.String()
		}
	}
	return proxy.Scope{TenantID: tenant, NetworkID: node.Network, DeviceID: device}
}

func assignmentConsumes(a models.AppProxyAssignment, node config.Node) bool {
	if a.Consumer {
		return true
	}
	// Older publications omit Consumer. A listed gateway without the flag is gateway-only.
	return !localIsGateway(a, node)
}

func localIsGateway(a models.AppProxyAssignment, node config.Node) bool {
	id := node.ID.String()
	for _, gw := range a.Gateways {
		if gw.NodeID == id {
			return true
		}
	}
	return false
}

func rolesFor(node config.Node, list []models.AppProxyAssignment) (client, gateway bool) {
	for _, a := range list {
		if assignmentConsumes(a, node) {
			client = true
		}
		if localIsGateway(a, node) {
			gateway = true
		}
	}
	return client, gateway
}

// Reconcile starts, updates or stops per-network runtimes from assignments.
func Reconcile(ctx context.Context) error {
	RefreshNeedClient()
	mu.Lock()
	nodes := config.GetNodes()
	wanted := map[string][]models.AppProxyAssignment{}
	for _, a := range assign {
		wanted[a.Network] = append(wanted[a.Network], a)
	}
	slog.Debug("appproxy reconcile runtimes", "assignments", len(assign), "networks", len(wanted), "nodes", len(nodes))
	clientNeeded := false
	for network, list := range wanted {
		node, ok := nodes[network]
		if !ok || !node.Connected {
			slog.Debug("appproxy skip network", "network", network, "present", ok, "connected", node.Connected)
			continue
		}
		slog.Debug("appproxy ensure runtime", "network", network, "node", node.ID.String(), "assignments", len(list))
		if err := ensureRuntimeLocked(ctx, node, list); err != nil {
			slog.Warn("app proxy reconcile failed", "network", network, "error", err)
			continue
		}
		if rt := runtimes[network]; rt != nil && rt.client {
			clientNeeded = true
		}
	}
	for network, rt := range runtimes {
		if _, ok := wanted[network]; ok {
			if node, exists := nodes[network]; exists && node.Connected {
				continue
			}
		}
		slog.Debug("appproxy stopping runtime", "network", network)
		stopRuntimeLocked(rt)
		delete(runtimes, network)
	}
	if clientNeeded {
		needClient.Store(true)
	}
	slog.Debug("appproxy reconcile done", "runtimes", len(runtimes), "clientNeeded", clientNeeded)
	healthTargets := make([]*netRuntime, 0, len(runtimes))
	for _, rt := range runtimes {
		healthTargets = append(healthTargets, rt)
	}
	mu.Unlock()
	applyGatewayHealth(ctx, healthTargets)
	return nil
}

func ensureRuntimeLocked(ctx context.Context, node config.Node, list []models.AppProxyAssignment) error {
	isClient, isGW := rolesFor(node, list)
	slog.Debug("appproxy roles", "network", node.Network, "client", isClient, "gateway", isGW, "overlay", node.Address.IP)
	if !isClient && !isGW {
		if cur := runtimes[node.Network]; cur != nil {
			stopRuntimeLocked(cur)
			delete(runtimes, node.Network)
		}
		return nil
	}
	roles := proxy.Role(0)
	if isClient {
		roles |= proxy.RoleClient
	}
	if isGW {
		roles |= proxy.RoleGateway
	}
	cur := runtimes[node.Network]
	if cur != nil && cur.rt != nil && cur.nodeID == node.ID.String() && cur.client == isClient && cur.gateway == isGW {
		slog.Debug("appproxy updating existing runtime", "network", node.Network)
		return applySnapshotLocked(cur, node, list)
	}
	if cur != nil {
		stopRuntimeLocked(cur)
		delete(runtimes, node.Network)
	}
	if replySink == nil {
		replySink = proxy.NewChanSink(256)
	}
	opts := proxy.Options{Roles: roles, Logger: slogAdapter{}}
	if isClient {
		opts.Client = proxy.ClientOptions{
			Scope:        scopeFor(node),
			IPv4Prefix:   proxy.SuggestedIPv4Prefix,
			PoolReserved: poolAvailable(node),
			Overlay:      overlayNet{local4: node.Address.IP, local6: node.Address6.IP},
			ReplySink:    replySink,
			Store:        &proxy.FileStore{Path: filepath.Join(config.GetNetclientPath(), "appproxy-"+node.Network+".json")},
		}
		slog.Debug("appproxy client pool", "reserved", opts.Client.PoolReserved, "prefix", proxy.SuggestedIPv4Prefix)
		if !opts.Client.PoolReserved {
			return proxy.ErrPoolNotReserved
		}
	}
	if isGW {
		addr, ok := overlayListen(node)
		if !ok {
			return fmt.Errorf("gateway overlay address missing")
		}
		slog.Debug("appproxy gateway listen", "addr", addr.String())
		opts.Gateway = proxy.GatewayOptions{
			ListenAddrs:       []netip.AddrPort{addr},
			Overlay:           overlayNet{local4: node.Address.IP, local6: node.Address6.IP},
			Identity:          overlayIdentity{network: node.Network},
			Resolver:          hostResolver{},
			DestDialer:        hostDestDialer{},
			SyntheticPrefixes: []netip.Prefix{proxy.SuggestedIPv4Prefix},
		}
	}
	rt, err := proxy.New(opts)
	if err != nil {
		slog.Debug("appproxy runtime new failed", "error", err)
		return err
	}
	if err := rt.Start(ctx); err != nil {
		slog.Debug("appproxy runtime start failed", "error", err)
		return err
	}
	slog.Debug("appproxy runtime started", "network", node.Network, "client", isClient, "gateway", isGW)
	nr := &netRuntime{network: node.Network, nodeID: node.ID.String(), rt: rt, client: isClient, gateway: isGW}
	runtimes[node.Network] = nr
	return applySnapshotLocked(nr, node, list)
}

func applySnapshotLocked(nr *netRuntime, node config.Node, list []models.AppProxyAssignment) error {
	revision++
	snap := proxy.Snapshot{Revision: revision}
	scope := scopeFor(node)
	for _, a := range list {
		pol := proxy.Policy{
			TenantID:  scope.TenantID,
			NetworkID: a.Network,
			AppID:     a.ID,
			Domains:   a.Domains,
			Action:    proxy.ActionAllow,
			Protocol:  proxy.ProtocolAny,
		}
		acl := proxy.ACLRule{
			TenantID:  scope.TenantID,
			NetworkID: a.Network,
			AppID:     a.ID,
			Domains:   a.Domains,
			Action:    proxy.ActionAllow,
			Protocol:  proxy.ProtocolAny,
		}
		for _, gw := range a.Gateways {
			pol.Gateways = append(pol.Gateways, gw.NodeID)
			ip := gw.Address
			if ip == "" {
				ip = gw.Address6
			}
			if ip == "" || gw.Port == 0 {
				continue
			}
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			prio := 1000 - gw.Metric
			ready := gw.ProxyReady || gw.NodeID == node.ID.String()
			snap.Gateways = append(snap.Gateways, proxy.GatewayNode{
				ID:         gw.NodeID,
				NetworkID:  a.Network,
				OverlayTCP: netip.AddrPortFrom(addr, gw.Port),
				Priority:   prio,
				Healthy:    true,
				ProxyReady: ready,
			})
		}
		snap.Policies = append(snap.Policies, pol)
		snap.ACLs = append(snap.ACLs, acl)
	}
	slog.Debug("appproxy apply snapshot", "network", nr.network, "revision", snap.Revision, "policies", len(snap.Policies), "gateways", len(snap.Gateways), "acls", len(snap.ACLs))
	if err := nr.rt.ApplySnapshot(snap); err != nil && err != proxy.ErrStaleSnapshot {
		slog.Debug("appproxy apply snapshot failed", "error", err)
		return err
	}
	nr.rev = snap.Revision
	return nil
}

func applyGatewayHealth(ctx context.Context, list []*netRuntime) {
	for _, nr := range list {
		if nr == nil || nr.rt == nil || !nr.client {
			continue
		}
		node, ok := config.GetNodes()[nr.network]
		if !ok {
			continue
		}
		var health []proxy.GatewayHealth
		seen := map[string]struct{}{}
		for _, a := range Assignments() {
			if a.Network != nr.network {
				continue
			}
			for _, gw := range a.Gateways {
				if _, ok := seen[gw.NodeID]; ok {
					continue
				}
				seen[gw.NodeID] = struct{}{}
				ready := gw.NodeID == node.ID.String() || probeGateway(ctx, node, gw)
				slog.Debug("appproxy gateway health", "id", gw.NodeID, "addr", gw.Address, "port", gw.Port, "ready", ready)
				health = append(health, proxy.GatewayHealth{
					ID:         gw.NodeID,
					Healthy:    true,
					ProxyReady: ready,
				})
			}
		}
		_ = nr.rt.ApplyHealth(health)
	}
}

func probeGateway(ctx context.Context, node config.Node, gw models.AppProxyGateway) bool {
	ip := gw.Address
	if ip == "" {
		ip = gw.Address6
	}
	if ip == "" || gw.Port == 0 {
		return false
	}
	dialCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	target := net.JoinHostPort(ip, fmt.Sprintf("%d", gw.Port))
	conn, err := overlayNet{local4: node.Address.IP, local6: node.Address6.IP}.DialContext(dialCtx, "tcp", target)
	if err != nil {
		slog.Debug("appproxy probe gateway failed", "target", target, "error", err)
		return false
	}
	slog.Debug("appproxy probe gateway ok", "target", target)
	_ = conn.Close()
	return true
}

func stopRuntimeLocked(nr *netRuntime) {
	if nr == nil || nr.rt == nil {
		return
	}
	_ = nr.rt.Stop(context.Background())
}

func overlayListen(node config.Node) (netip.AddrPort, bool) {
	if node.Address.IP != nil {
		if a, ok := netip.AddrFromSlice(node.Address.IP); ok {
			return netip.AddrPortFrom(a.Unmap(), listenPort), true
		}
	}
	if node.Address6.IP != nil {
		if a, ok := netip.AddrFromSlice(node.Address6.IP); ok {
			return netip.AddrPortFrom(a, listenPort), true
		}
	}
	return netip.AddrPort{}, false
}

func poolAvailable(node config.Node) bool {
	p := proxy.SuggestedIPv4Prefix
	if prefixOverlapsNode(p, node) {
		return false
	}
	for _, other := range config.GetNodes() {
		if prefixOverlapsNode(p, other) {
			return false
		}
	}
	if h := config.Netclient(); h != nil {
		for _, iface := range h.Interfaces {
			if iface.Address.IP != nil {
				if a, ok := netip.AddrFromSlice(iface.Address.IP); ok && p.Contains(a.Unmap()) {
					return false
				}
			}
		}
	}
	return true
}

func prefixOverlapsNode(p netip.Prefix, node config.Node) bool {
	if node.NetworkRange.IP != nil {
		if pfx, err := prefixFromIPNet(node.NetworkRange); err == nil && pfx.Overlaps(p) {
			return true
		}
	}
	if node.NetworkRange6.IP != nil {
		if pfx, err := prefixFromIPNet(node.NetworkRange6); err == nil && pfx.Overlaps(p) {
			return true
		}
	}
	if node.Address.IP != nil {
		if a, ok := netip.AddrFromSlice(node.Address.IP); ok && p.Contains(a.Unmap()) {
			return true
		}
	}
	for _, r := range node.EgressGatewayRanges {
		_, n, err := net.ParseCIDR(r)
		if err != nil {
			if ip := net.ParseIP(r); ip != nil {
				if a, ok := netip.AddrFromSlice(ip); ok && p.Contains(a.Unmap()) {
					return true
				}
			}
			continue
		}
		if pfx, err := prefixFromIPNet(*n); err == nil && pfx.Overlaps(p) {
			return true
		}
	}
	return false
}

func prefixFromIPNet(n net.IPNet) (netip.Prefix, error) {
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("invalid network")
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones), nil
}

// StopAll stops every runtime and clears mappings for logout.
func StopAll() {
	slog.Debug("appproxy stop all")
	mu.Lock()
	defer mu.Unlock()
	for network, rt := range runtimes {
		if node, ok := config.GetNodes()[network]; ok && rt.rt != nil {
			rt.rt.ClearScope(scopeFor(node))
		}
		stopRuntimeLocked(rt)
		delete(runtimes, network)
	}
	assign = nil
	needClient.Store(false)
}

// ClearNetwork stops one network runtime.
func ClearNetwork(network string) {
	slog.Debug("appproxy clear network", "network", network)
	mu.Lock()
	if rt, ok := runtimes[network]; ok {
		if node, exists := config.GetNodes()[network]; exists && rt.rt != nil {
			rt.rt.ClearScope(scopeFor(node))
		}
		stopRuntimeLocked(rt)
		delete(runtimes, network)
	}
	mu.Unlock()
	RefreshNeedClient()
}

// Consuming is true when any client runtime is active.
func Consuming() bool {
	mu.Lock()
	defer mu.Unlock()
	for _, rt := range runtimes {
		if rt != nil && rt.client && rt.rt != nil {
			return true
		}
	}
	return false
}

// Status aggregates runtime status for diagnostics.
func Status() []proxy.Status {
	mu.Lock()
	defer mu.Unlock()
	var out []proxy.Status
	for _, rt := range runtimes {
		if rt.rt != nil {
			out = append(out, rt.rt.Status())
		}
	}
	return out
}

// Advertise updates host capability flags before check-in.
func Advertise(h *schema.Host) {
	if h == nil {
		return
	}
	h.AppProxyConsumer = true
	h.AppProxyGateway = true
	slog.Debug("appproxy advertise consumer/gateway capabilities")
}

type slogAdapter struct{}

func (slogAdapter) Debug(msg string, kv ...any) { slog.Debug(msg, kv...) }
func (slogAdapter) Info(msg string, kv ...any)  { slog.Info(msg, kv...) }
func (slogAdapter) Warn(msg string, kv ...any)  { slog.Warn(msg, kv...) }
func (slogAdapter) Error(msg string, kv ...any) { slog.Error(msg, kv...) }
