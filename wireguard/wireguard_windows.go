package wireguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/firewall"
	"github.com/gravitl/netclient/local"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/logger"
	"golang.org/x/exp/slog"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// TODO: update from netsh to a more programmatic approach.

// NCIface.Create - makes a new Wireguard interface and sets given addresses
func (nc *NCIface) Create() error {
	// TCP uplink needs userspace wireguard-go + relayTCPBind (Wintun). WireGuardNT
	// cannot host a custom conn.Bind, so divert traffic over TCP when required.
	if relayTCPUserspaceNeeded() {
		slog.Info("TCP uplink enabled: using userspace WireGuard (Wintun) for conn.Bind integration")
		// Measured before the adapter exists, as in the WireGuardNT path below, so
		// netmaker itself can never be the interface that resolves.
		var ifaceMetric uint32
		if !nc.IsTestIface {
			ifaceMetric, _ = cachedResolvingInterfaceMetric()
		}
		if err := nc.createUserSpaceWG(); err != nil {
			return err
		}
		if err := nc.setInterfaceMetric(ifaceMetric); err != nil {
			slog.Warn("failed to set userspace interface metric", "error", err)
		}
		if err := local.EnableForwardingOnInterfaces(nc.Name); err != nil {
			slog.Warn("failed to enable forwarding/weak-host on userspace netmaker iface", "error", err)
		}
		firewall.RefreshACLInterface()
		return nil
	}

	wgMutex.Lock()
	defer wgMutex.Unlock()

	var ifaceMetric uint32
	if !nc.IsTestIface {
		ifaceMetric, _ = cachedResolvingInterfaceMetric()
	}

	adapter, err := driver.OpenAdapter(nc.Name)
	if err != nil {
		slog.Info("creating Windows tunnel")
		idString := config.Netclient().Host.ID.String()
		if idString == "" {
			idString = config.DefaultHostID
		}
		if nc.IsTestIface {
			idString = uuid.NewString()
		}
		windowsGUID, err := windows.GUIDFromString("{" + idString + "}")
		if err != nil {
			slog.Error("generating guid error: ", "error", err)
			return err
		}
		adapter, err = driver.CreateAdapter(nc.Name, "WireGuard", &windowsGUID)
		if err != nil {
			// Check if adapter already exists - try to open it again
			if strings.Contains(err.Error(), "already exists") || strings.Contains(err.Error(), "Cannot create a file when that file already exists") {
				slog.Info("adapter already exists, attempting to open it")
				// Retry opening the adapter - it might have been created by another process
				var openErr error
				adapter, openErr = driver.OpenAdapter(nc.Name)
				if openErr != nil {
					slog.Error("creating adapter error (adapter exists but cannot be opened): ", "error", err, "openError", openErr)
					return fmt.Errorf("adapter exists but cannot be opened: %w (original error: %v)", openErr, err)
				}
				slog.Info("successfully opened existing adapter")
				err = nil // Clear the error since we successfully opened the adapter
			} else {
				slog.Error("creating adapter error: ", "error", err)
				return err
			}
		}
	} else {
		slog.Info("re-using existing adapter")
	}

	slog.Info("created Windows tunnel")
	nc.Iface = adapter
	err = adapter.SetAdapterState(driver.AdapterStateUp)
	if err != nil {
		return err
	}

	if err := nc.setInterfaceMetric(ifaceMetric); err != nil {
		return err
	}
	// Re-apply after iface is up — early daemon SetIPForwarding often runs before
	// the adapter exists, leaving Forwarding/WeakHost disabled (breaks GW relay).
	if err := local.EnableForwardingOnInterfaces(nc.Name); err != nil {
		slog.Warn("failed to enable forwarding/weak-host on netmaker iface", "error", err)
	}
	// Same timing hole for WFP: Init binds before the adapter exists, so default
	// IPFORWARD deny never installs and egress IP restrictions do not block.
	firewall.RefreshACLInterface()
	return nil
}

// setInterfaceMetric puts the netmaker interface one step behind the interface
// that resolves DNS, so Windows keeps preferring that one for resolution.
func (nc *NCIface) setInterfaceMetric(resolvingMetric uint32) error {
	if resolvingMetric == 0 {
		return nil
	}
	_, err := runPSCommand(fmt.Sprintf("Set-NetIPInterface -InterfaceAlias '%s' -InterfaceMetric %d", nc.Name, resolvingMetric+1))
	return err
}

// NCIface.ApplyAddrs syncs overlay node addresses to the connected set.
// Diff-based (delete stale / add missing) instead of SetIPAddresses flush —
// a full flush drops on-link exit defaults (0.0.0.0/0). Exit routing stays in
// SetInternetGw / RestoreInternetGw only.
func (nc *NCIface) ApplyAddrs() error {
	wantByAddr := make(map[netip.Addr]netip.Prefix, len(nc.Addresses))
	for i := range nc.Addresses {
		if nc.Addresses[i].IP == nil || nc.Addresses[i].Network.IP == nil {
			continue
		}
		maskSize, _ := nc.Addresses[i].Network.Mask.Size()
		slog.Info("appending address", "address", fmt.Sprintf("%s/%d to nm interface", nc.Addresses[i].IP.String(), maskSize))
		addr, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", nc.Addresses[i].IP.String(), maskSize))
		if err != nil {
			slog.Error("failed to append ip to Netclient adapter", "error", err)
			continue
		}
		wantByAddr[addr.Addr()] = addr
	}

	luid, err := nc.applyAddrsLUID()
	if err != nil {
		return err
	}
	return syncWindowsIfaceAddrs(luid, wantByAddr)
}

func (nc *NCIface) applyAddrsLUID() (winipcfg.LUID, error) {
	if UserspaceWGActive() {
		iface, err := net.InterfaceByName(nc.Name)
		if err != nil {
			return 0, fmt.Errorf("userspace iface %s: %w", nc.Name, err)
		}
		luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
		if err != nil {
			return 0, fmt.Errorf("userspace LUID: %w", err)
		}
		return luid, nil
	}
	// Configure often runs on a fresh NCIface without Create — Iface is nil.
	// Prefer the open adapter handle; otherwise resolve via the OS iface name
	// so we return a clean error instead of panicking on a nil type assert.
	if adapter, ok := nc.Iface.(*driver.Adapter); ok && adapter != nil {
		return adapter.LUID(), nil
	}
	return netmakerRouteLUID()
}

// syncWindowsIfaceAddrs removes stale unicast addrs and adds missing ones without
// FlushIPAddresses (which tears down exit default routes).
func syncWindowsIfaceAddrs(luid winipcfg.LUID, wantByAddr map[netip.Addr]netip.Prefix) error {
	rows, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return err
	}
	have := make(map[netip.Addr]struct{})
	for i := range rows {
		if rows[i].InterfaceLUID != luid {
			continue
		}
		ip := rows[i].Address.Addr()
		if !ip.IsValid() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			continue
		}
		pfx := netip.PrefixFrom(ip, int(rows[i].OnLinkPrefixLength))
		if _, keep := wantByAddr[ip]; keep {
			have[ip] = struct{}{}
			continue
		}
		if err := luid.DeleteIPAddress(pfx); err != nil {
			slog.Warn("failed to delete iface address", "addr", pfx.String(), "error", err)
		}
	}
	for ip, pfx := range wantByAddr {
		if _, ok := have[ip]; ok {
			continue
		}
		if err := luid.AddIPAddress(pfx); err != nil {
			slog.Warn("failed to add iface address", "addr", pfx.String(), "error", err)
		}
	}
	return nil
}

// RemoveRoutes removes egress routes using the stored addr shape (not current
// node count). Always also deletes the on-link form for each destination so a
// single→multi transition cannot leave On-link + via-GW duplicates.
func RemoveRoutes(addrs []ifaceAddress) {
	luid, err := netmakerRouteLUID()
	if err != nil {
		slog.Error("failed to get netmaker LUID for route removal", "error", err)
		return
	}
	for _, addr := range addrs {
		if addr.Network.IP == nil || addr.Network.String() == IPv4Network ||
			addr.Network.String() == IPv6Network {
			continue
		}
		dest, onLink, viaGW, ok := windowsEgressRemoveNexthops(addr)
		if !ok {
			continue
		}
		slog.Info("removing route from interface",
			"dst", addr.Network.String(), "onlink", onLink.String(), "via", viaGW.IsValid())
		if err := luid.DeleteRoute(dest, onLink); err != nil && !windowsRouteGone(err) {
			slog.Warn("failed to remove on-link egress route", "dst", addr.Network.String(), "error", err)
		}
		if viaGW.IsValid() {
			if err := luid.DeleteRoute(dest, viaGW); err != nil && !windowsRouteGone(err) {
				slog.Warn("failed to remove via-gw egress route", "dst", addr.Network.String(), "error", err)
			}
		}
	}
}

// removeOrphanEgressRoutes deletes leftover site-egress CIDRs on the netmaker
// adapter when EgressRouteCache was already cleared. Windows ApplyAddrs only
// syncs addresses and does not flush routes (Linux does), so quit/logout can
// otherwise leave egress ranges installed.
func removeOrphanEgressRoutes() {
	luid, err := netmakerRouteLUID()
	if err != nil {
		return
	}
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		slog.Warn("failed to list routes for egress orphan sweep", "error", err)
		return
	}
	for i := range rows {
		if rows[i].InterfaceLUID != luid {
			continue
		}
		dest := rows[i].DestinationPrefix.Prefix()
		if !dest.IsValid() || isWindowsProtectedIfaceRoute(dest) {
			continue
		}
		nextHop := rows[i].NextHop.Addr()
		slog.Info("removing orphan egress route from interface",
			"dst", dest.String(), "nexthop", nextHop.String())
		if err := luid.DeleteRoute(dest, nextHop); err != nil && !windowsRouteGone(err) {
			slog.Warn("failed to remove orphan egress route",
				"dst", dest.String(), "error", err)
		}
	}
}

// isWindowsProtectedIfaceRoute reports destinations RemoveEgress must not
// delete: internet-exit defaults / half-defaults owned by SetInternetGw.
func isWindowsProtectedIfaceRoute(dest netip.Prefix) bool {
	if !dest.IsValid() {
		return true
	}
	switch dest.String() {
	case IPv4Network, IPv6Network,
		"0.0.0.0/1", "128.0.0.0/1",
		"::/1", "8000::/1":
		return true
	default:
		return false
	}
}

// SetRoutes sets egress CIDRs on the netmaker interface.
//
// Single-network: on-link (nexthop unspecified), same as Linux without Src/Gw.
// Multi-network: via EgressGwAddr with a permanent neighbor entry so the route
// does not sit in Probe forever. Windows then prefers a source address on the
// nexthop's subnet (the owning NodeAddr) — Linux parity for Src+Gw.
func SetRoutes(addrs []ifaceAddress) error {
	luid, err := netmakerRouteLUID()
	if err != nil {
		slog.Error("failed to get netmaker LUID for routes", "error", err)
		return err
	}
	multi := len(config.GetNodes()) > 1
	for _, addr := range addrs {
		if (multi && addr.IP == nil) || addr.Network.IP == nil || addr.Network.String() == IPv4Network ||
			addr.Network.String() == IPv6Network || (multi && addr.GwIP == nil) {
			continue
		}
		dest, nextHop, ok := windowsEgressRouteAddrs(addr, multi)
		if !ok {
			continue
		}
		metric := egressMetric(addr.Metric)
		if multi {
			if err := ensureOverlayNeighbor(addr.GwIP); err != nil {
				slog.Warn("failed to seed overlay neighbor for egress gw",
					"gw", addr.GwIP.String(), "error", err)
			}
		}
		slog.Info("adding route to interface",
			"dst", addr.Network.String(), "nexthop", nextHop.String(),
			"src", addr.IP.String(), "metric", metric)
		if err := luid.AddRoute(dest, nextHop, metric); err != nil && !windowsRouteExists(err) {
			slog.Error("failed to apply egress route", "dst", addr.Network.String(), "error", err)
		}
	}
	return nil
}

func netmakerRouteLUID() (winipcfg.LUID, error) {
	iface, err := net.InterfaceByName(ncutils.GetInterfaceName())
	if err != nil {
		return 0, err
	}
	return winipcfg.LUIDFromIndex(uint32(iface.Index))
}

// windowsEgressRouteAddrs builds destination/nexthop for AddRoute.
// Multi-net uses GwIP as nexthop (Linux Gw); single-net uses unspecified (on-link).
func windowsEgressRouteAddrs(addr ifaceAddress, multi bool) (dest netip.Prefix, nextHop netip.Addr, ok bool) {
	dest, ok = windowsEgressDest(addr)
	if !ok {
		return netip.Prefix{}, netip.Addr{}, false
	}
	if multi && addr.GwIP != nil {
		nextHop, ok = netip.AddrFromSlice(addr.GwIP)
		if !ok {
			return netip.Prefix{}, netip.Addr{}, false
		}
		return dest, nextHop.Unmap(), true
	}
	if addr.Network.IP.To4() != nil {
		return dest, netip.IPv4Unspecified(), true
	}
	return dest, netip.IPv6Unspecified(), true
}

// windowsEgressRemoveNexthops returns dest, on-link nexthop, and optional via-GW
// nexthop for DeleteRoute. On-link is always cleared; via-GW when GwIP was stored.
func windowsEgressRemoveNexthops(addr ifaceAddress) (dest netip.Prefix, onLink, viaGW netip.Addr, ok bool) {
	dest, ok = windowsEgressDest(addr)
	if !ok {
		return netip.Prefix{}, netip.Addr{}, netip.Addr{}, false
	}
	if addr.Network.IP.To4() != nil {
		onLink = netip.IPv4Unspecified()
	} else {
		onLink = netip.IPv6Unspecified()
	}
	if addr.GwIP != nil {
		viaGW, ok = netip.AddrFromSlice(addr.GwIP)
		if !ok {
			return dest, onLink, netip.Addr{}, true
		}
		viaGW = viaGW.Unmap()
	}
	return dest, onLink, viaGW, true
}

func windowsEgressDest(addr ifaceAddress) (netip.Prefix, bool) {
	ones, bits := addr.Network.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(addr.Network.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	dest := netip.PrefixFrom(ip.Unmap(), ones)
	if !dest.IsValid() {
		return netip.Prefix{}, false
	}
	return dest, true
}

// ensureOverlayNeighbor installs a permanent neighbor for an overlay nexthop so
// Windows does not leave multi-net egress routes in Probe (WG never answers ND).
func ensureOverlayNeighbor(gw net.IP) error {
	if gw == nil {
		return errors.New("nil gateway")
	}
	iface, err := net.InterfaceByName(ncutils.GetInterfaceName())
	if err != nil {
		return err
	}
	mac := iface.HardwareAddr
	if len(mac) == 0 {
		mac = net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	}
	macStr := strings.ReplaceAll(mac.String(), ":", "-")
	family := "ipv4"
	if gw.To4() == nil {
		family = "ipv6"
	}
	cmd := fmt.Sprintf("netsh interface %s add neighbors %q %s %s",
		family, ncutils.GetInterfaceName(), gw.String(), macStr)
	out, err := ncutils.RunCmd(cmd, false)
	if err != nil && !windowsNeighborExists(out, err) {
		// Already present under a different MAC — force update.
		setCmd := fmt.Sprintf("netsh interface %s set neighbors %q %s %s",
			family, ncutils.GetInterfaceName(), gw.String(), macStr)
		out2, err2 := ncutils.RunCmd(setCmd, false)
		if err2 != nil && !windowsNeighborExists(out2, err2) {
			return fmt.Errorf("%v (%s)", err2, strings.TrimSpace(out2))
		}
	}
	return nil
}

func windowsRouteExists(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "already exists") || strings.Contains(s, "exists")
}

func windowsRouteGone(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "not found") ||
		strings.Contains(s, "element not found") ||
		strings.Contains(s, "no such")
}

func windowsNeighborExists(out string, err error) bool {
	s := strings.ToLower(out + " " + errString(err))
	return strings.Contains(s, "already exists") ||
		strings.Contains(s, "object already exists") ||
		strings.Contains(s, "element exists")
}

func getInterfaceInfo() (iList []string, err error) {
	//get current interfaces
	output, err := ncutils.RunCmd("netsh int ipv4 show interfaces", true)
	if err != nil {
		return iList, err
	}

	if strings.Contains(output, "\r") {
		iList = strings.Split(output, "\r")
	} else if strings.Contains(output, "\n") {
		iList = strings.Split(output, "\n")
	}

	return iList, nil
}

// getDefaultGateway - returns the highest-priority default gateway route for the given IP family ("v4" or "v6").
func getDefaultGateway(family string) (output []string, err error) {
	var cmd, network string
	switch family {
	case "v6":
		cmd = "netsh int ipv6 show route"
		network = IPv6Network
	default:
		cmd = "netsh int ipv4 show route"
		network = IPv4Network
	}

	input, err := ncutils.RunCmd(cmd, true)
	if err != nil {
		return []string{}, err
	}

	var rList []string
	if strings.Contains(input, "\r") {
		rList = strings.Split(input, "\r")
	} else if strings.Contains(input, "\n") {
		rList = strings.Split(input, "\n")
	}

	rLines := []string{}
	for _, l := range rList {
		if strings.Contains(l, network) {
			rLines = append(rLines, l)
		}
	}

	//in case that multiple default gateway in the route table, return the one with higher priority
	if len(rLines) == 0 {
		return []string{}, nil
	} else if len(rLines) == 1 {
		output = strings.Fields(rLines[0])
	} else {
		metric := 10000
		iList, err := getInterfaceInfo()
		if err != nil {
			iList = []string{}
		} else {
			//remove the empty and title lines
			iList = iList[3:]
		}
		for _, r := range rLines {
			//on Windows, when "Automatic Metric" is enabled on interface, there is a default metric for each route entry
			//So the overall metric will be "default metric"+"route entry metric"
			dMetric := 0
			rArray := strings.Fields(r)

			//get the default metric value,  dMetric, by matching the interface Idx
			if len(iList) > 0 {
				for _, if1 := range iList {
					iArray := strings.Fields(if1)

					//match with Idx, first column in interface info,  last second column in route info
					if strings.TrimSpace(rArray[len(rArray)-2]) == strings.TrimSpace(iArray[0]) {
						//default metric in in the second column in inteface info
						j, err := strconv.Atoi(iArray[1])
						if err == nil && j >= 0 {
							dMetric = j
							break
						}
					}
				}
			}

			//get the gateway ip with lowest metric
			i, err := strconv.Atoi(rArray[2])
			if err == nil && i+dMetric <= metric {
				metric = i
				output = rArray
			}
		}
	}

	if len(output) == 0 {
		output = strings.Fields(rLines[0])
	}
	return output, nil
}

// GetDefaultGatewayIp - get current default gateway ip
func GetDefaultGatewayIp() (ip net.IP, err error) {

	//filter and get current default gateway route
	gwRoute, err := getDefaultGateway("v4")
	if err != nil || len(gwRoute) == 0 {
		return ip, errors.New("no default gateway found, please run command route -n to check in the route table")
	}

	//get the ip address from the last column
	ipString := strings.TrimSpace(gwRoute[len(gwRoute)-1])
	ip = net.ParseIP(ipString)

	return ip, nil
}

// GetDefaultGatewayIp6 - get current default gateway IPv6 address when present.
func GetDefaultGatewayIp6() (ip net.IP, err error) {
	if len(config.Netclient().OriginalDefaultGatewayIp6) > 0 {
		return config.Netclient().OriginalDefaultGatewayIp6, nil
	}
	gwRoute, err := getDefaultGateway("v6")
	if err != nil || len(gwRoute) == 0 {
		return nil, errors.New("no IPv6 default gateway found")
	}
	ipString := strings.TrimSpace(gwRoute[len(gwRoute)-1])
	ip = net.ParseIP(ipString)
	if ip == nil || ip.To4() != nil {
		return nil, errors.New("no IPv6 default gateway found")
	}
	return ip, nil
}

// SetInternetGw - set a new default gateway and the route to Internet Gw's ip address.
// Installs IPv4 and/or IPv6 OS default routes when the corresponding nexthop is present.
func SetInternetGw(publicKey string, gw4, gw6 net.IP) (err error) {
	if IsZeroWGPublicKey(publicKey) {
		return fmt.Errorf("internet gateway peer public key is empty")
	}
	// Resolve+pin API/broker on LAN before 0.0.0.0/0 moves onto the exit.
	SyncControlPlaneUnderlayPins()
	err = setDefaultRoutesOnHost(publicKey, gw4, gw6)
	if len(config.Netclient().CurrGwNmIP) > 0 || len(config.Netclient().CurrGwNmIP6) > 0 {
		GetIGWMonitor().Monitor(publicKey, gw4, gw6)
		if err != nil {
			slog.Warn("internet gateway partially configured", "error", err.Error())
		}
		return nil
	}
	return err
}

func setDefaultRoutesOnHost(publicKey string, gw4, gw6 net.IP) error {
	armUnderlayPins()
	var firstErr error
	if len(gw4) > 0 {
		if err := setInternetGwV4(publicKey, gw4); err != nil {
			slog.Error("failed to set IPv4 internet gateway", "error", err.Error())
			firstErr = err
		}
	}
	if len(gw6) > 0 {
		if err := setInternetGwV6(publicKey, gw6); err != nil {
			slog.Error("failed to set IPv6 internet gateway", "error", err.Error())
			if firstErr == nil {
				firstErr = err
			}
		}
	} else if shouldBlockIPv6Leak(gw4, gw6) {
		if err := blockIPv6LeakOnIGW(); err != nil {
			slog.Error("failed to divert IPv6 off ISP for IPv4-only exit", "error", err.Error())
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	// Reinstall more-specific egress CIDRs so they win over on-link 0.0.0.0/0
	// after IGW install or monitor recovery.
	reapplyCachedEgressRoutes()
	return firstErr
}

// blockIPv6LeakOnIGW pulls IPv6 off the ISP when the exit is IPv4-only.
// On-link ::/0 via netmaker wins over the LAN default; without peer ::/0
// AllowedIPs traffic fails closed and apps fall back to IPv4 via the exit.
func blockIPv6LeakOnIGW() error {
	logger.Log(0, "IPv4-only exit: diverting IPv6 off ISP to prevent leak")
	addGwCmd := fmt.Sprintf("netsh int ipv6 add route %s interface=%s store=active metric=0", IPv6Network, ncutils.GetInterfaceName())
	out, err := ncutils.RunCmd(addGwCmd, false)
	if err != nil && !isNetshAlreadyExists(out) {
		return fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	return nil
}

func clearIPv6LeakOnIGW() {
	delCmd := fmt.Sprintf("netsh int ipv6 delete route %s interface=%s store=active", IPv6Network, ncutils.GetInterfaceName())
	out, err := ncutils.RunCmd(delCmd, false)
	if err != nil && !isNetshNotFound(err, out) {
		slog.Warn("failed to clear IPv6 leak-block route", "error", err, "out", strings.TrimSpace(out))
	}
}

// setInternetGwV6 - set a new default gateway and the route to Internet Gw's ip address
func setInternetGwV6(publicKey string, networkIP net.IP) (err error) {
	// Capture original IPv6 default gateway without clobbering the IPv4 original.
	if len(config.Netclient().OriginalDefaultGatewayIp6) == 0 {
		if gwRoute, err := getDefaultGateway("v6"); err == nil && len(gwRoute) > 0 {
			ipString := strings.TrimSpace(gwRoute[len(gwRoute)-1])
			if ip := net.ParseIP(ipString); ip != nil && ip.To4() == nil {
				config.Netclient().OriginalDefaultGatewayIp6 = ip
			}
		}
	}

	//get current default gateway route
	gwRoute, err := getDefaultGateway("v6")
	if err != nil || len(gwRoute) == 0 {
		if err != nil {
			slog.Error("no default gateway found, please run command route -n to check in the route table", "error", errString(err))
		}
	} else {
		//if default gateway metric is 0, then reset it to 50
		ipString := strings.TrimSpace(gwRoute[len(gwRoute)-1])
		metric := strings.TrimSpace(gwRoute[2])
		if metric == "0" && ipString != networkIP.String() {
			parsed := net.ParseIP(ipString)
			if parsed != nil && parsed.To4() == nil {
				if len(config.Netclient().OriginalDefaultGatewayIp6) == 0 {
					config.Netclient().OriginalDefaultGatewayIp6 = parsed
				}
				//set the original gateway metric to 50
				setGwCmd := fmt.Sprintf("netsh int ipv6 set route %s interface=%s nexthop=%s store=active metric=50", IPv6Network, strings.TrimSpace(gwRoute[len(gwRoute)-2]), ipString)

				_, err = ncutils.RunCmd(setGwCmd, true)
				if err != nil {
					slog.Error("Failed to set original gateway route metric", "error", err.Error())
					slog.Error("please change the metric to 50 manaull to avoid issue", "error")
					slog.Error("netsh int ipv6 set route ::/0 interface=<Idx> nexthop=<ipv6 address> store=active metric=50", "error")
				}
			}
		}
	}
	if lan, ok := lanDefaultRoute(true, networkIP); ok {
		config.Netclient().OriginalDefaultGatewayIp6 = lan.gw
		syncWindowsUnderlayPins(true, publicKey, lan)
	}

	if err := addWindowsIGWDefaultRoute(true, networkIP); err != nil {
		return err
	}

	config.Netclient().CurrGwNmIP6 = networkIP
	if len(config.Netclient().CurrGwNmIP) == 0 {
		config.Netclient().CurrGwNmIP = networkIP
	}
	return config.WriteNetclientConfig()
}

// setInternetGwV4 - set a new default gateway and the route to Internet Gw's ip address.
// Underlay pinning is best-effort: only failing to install 0.0.0.0/0 itself is
// treated as an error, so a pin problem can never leave the host without exit
// routing.
func setInternetGwV4(publicKey string, networkIP net.IP) error {
	if lan, ok := lanDefaultRouteV4(networkIP); ok {
		config.Netclient().OriginalDefaultGatewayIp = lan.gw
		if lan.metric == "0" {
			setGwCmd := fmt.Sprintf("netsh int ipv4 set route %s interface=%s nexthop=%s store=active metric=50", IPv4Network, lan.ifaceIdx, lan.gw)
			if _, err := ncutils.RunCmd(setGwCmd, false); err != nil {
				slog.Error("Failed to set original gateway route metric", "error", err.Error())
			}
		}
		syncWindowsUnderlayPins(false, publicKey, lan)
	} else {
		slog.Warn("no LAN default gateway found; exit-node underlay cannot be pinned",
			"public_key_prefix", publicKey[:min(8, len(publicKey))])
	}

	// Single-net: on-link 0.0.0.0/0 (WG never answers ND for an overlay nexthop).
	// Multi-net: via exit overlay nexthop + permanent neighbor (same as site
	// egress). That makes Windows pick src on the exit network without marking
	// other networks SkipAsSource (which would break their egress routes).
	if err := addWindowsIGWDefaultRoute(false, networkIP); err != nil {
		return err
	}

	config.Netclient().CurrGwNmIP = networkIP
	return config.WriteNetclientConfig()
}

func connectedNodeCount() int {
	n := 0
	for _, node := range config.GetNodes() {
		if node.Connected {
			n++
		}
	}
	return n
}

// addWindowsIGWDefaultRoute installs IPv4 or IPv6 default via the netmaker iface.
// multi-net uses nexthop=exit overlay IP so source selection stays on that net.
func addWindowsIGWDefaultRoute(ipv6 bool, networkIP net.IP) error {
	fam := "ipv4"
	dest := IPv4Network
	if ipv6 {
		fam = "ipv6"
		dest = IPv6Network
	}
	iface := ncutils.GetInterfaceName()
	// Prefer via-nexthop only when multiple networks are actually up — that is
	// when Windows would otherwise pick the wrong iface address as src.
	multi := connectedNodeCount() > 1 && networkIP != nil
	if multi {
		if err := ensureOverlayNeighbor(networkIP); err != nil {
			slog.Warn("failed to seed overlay neighbor for exit gw",
				"gw", networkIP.String(), "error", err)
		}
		// Drop on-link + any prior via so the new via-gw row is unambiguous.
		_ = deleteWindowsIGWDefaultRoute(ipv6, networkIP, igwNexthopForFamily(ipv6))
		addGwCmd := fmt.Sprintf("netsh int %s add route %s interface=%s nexthop=%s store=active metric=0",
			fam, dest, iface, networkIP.String())
		out, err := ncutils.RunCmd(addGwCmd, false)
		if err != nil && !isNetshAlreadyExists(out) {
			slog.Error("Failed to add multi-net exit route", "error", err.Error(), "out", strings.TrimSpace(out))
			return err
		}
		if src := igwSourceIP(networkIP); src != nil {
			logger.Log(0, "exit", fam, "route via", networkIP.String(), "src prefers", src.String())
		}
		return nil
	}
	_ = deleteWindowsIGWDefaultRoute(ipv6, igwNexthopForFamily(ipv6))
	addGwCmd := fmt.Sprintf("netsh int %s add route %s interface=%s store=active metric=0", fam, dest, iface)
	out, err := ncutils.RunCmd(addGwCmd, false)
	if err != nil && !isNetshAlreadyExists(out) {
		slog.Error("Failed to add route table", "error", err.Error(), "out", strings.TrimSpace(out))
		return err
	}
	return nil
}

// deleteWindowsIGWDefaultRoute removes the on-link default and any via-nexthop
// forms listed in vias (multi-net exit uses nexthop=exit overlay IP).
func deleteWindowsIGWDefaultRoute(ipv6 bool, vias ...net.IP) error {
	fam := "ipv4"
	dest := IPv4Network
	if ipv6 {
		fam = "ipv6"
		dest = IPv6Network
	}
	iface := ncutils.GetInterfaceName()
	var firstErr error
	delCmd := fmt.Sprintf("netsh int %s delete route %s interface=%s store=active", fam, dest, iface)
	out, err := ncutils.RunCmd(delCmd, false)
	if err != nil && !isNetshNotFound(err, out) {
		firstErr = err
	}
	seen := map[string]struct{}{}
	for _, via := range vias {
		if via == nil {
			continue
		}
		key := via.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		delVia := fmt.Sprintf("netsh int %s delete route %s interface=%s nexthop=%s store=active",
			fam, dest, iface, key)
		out, err := ncutils.RunCmd(delVia, false)
		if err != nil && !isNetshNotFound(err, out) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func igwNexthopForFamily(ipv6 bool) net.IP {
	nc := config.Netclient()
	if nc == nil {
		return nil
	}
	if ipv6 {
		if len(nc.CurrGwNmIP6) > 0 {
			return nc.CurrGwNmIP6
		}
		if len(nc.CurrGwNmIP) > 0 && nc.CurrGwNmIP.To4() == nil {
			return nc.CurrGwNmIP
		}
		return nil
	}
	if len(nc.CurrGwNmIP) > 0 && nc.CurrGwNmIP.To4() != nil {
		return nc.CurrGwNmIP
	}
	return nil
}

// lanRouteV4 describes the pre-exit (underlay) default route of one family.
type lanRouteV4 struct {
	ifaceIdx string
	gw       net.IP
	metric   string
}

func (l lanRouteV4) via() string { return l.ifaceIdx + "|" + l.gw.String() }

var windowsPinOps = underlayPinOps{install: installWindowsPin, remove: removeWindowsPin}

func netshFamily(ip net.IP) (family, prefix string) {
	if ip.To4() != nil {
		return "ipv4", "/32"
	}
	return "ipv6", "/128"
}

func installWindowsPin(ip net.IP, via string) error {
	idx, gw, ok := strings.Cut(via, "|")
	if !ok {
		return fmt.Errorf("malformed pin next hop %q", via)
	}
	fam, prefix := netshFamily(ip)
	addCmd := fmt.Sprintf("netsh int %s add route %s%s interface=%s nexthop=%s store=active metric=1", fam, ip, prefix, idx, gw)
	out, err := ncutils.RunCmd(addCmd, false)
	if err == nil {
		return nil
	}
	if !isNetshAlreadyExists(out) {
		return fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	// A pre-existing route may point at a gateway from a previous network;
	// replace it rather than trusting it.
	removeWindowsPin(ip, "")
	if out, err = ncutils.RunCmd(addCmd, false); err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(out), err)
	}
	return nil
}

// removeWindowsPin deletes the pin without an interface filter when via is
// unknown: once 0.0.0.0/0 is on netmaker, getDefaultGateway returns the
// netmaker row, so an interface-scoped delete would silently miss the pin.
func removeWindowsPin(ip net.IP, via string) {
	fam, prefix := netshFamily(ip)
	delCmd := fmt.Sprintf("netsh int %s delete route %s%s store=active", fam, ip, prefix)
	if idx, gw, ok := strings.Cut(via, "|"); ok {
		delCmd = fmt.Sprintf("netsh int %s delete route %s%s interface=%s nexthop=%s store=active", fam, ip, prefix, idx, gw)
	}
	out, err := ncutils.RunCmd(delCmd, false)
	if err != nil && !isNetshNotFound(err, out) {
		slog.Warn("Failed to delete exit-node host route", "cmd", delCmd,
			"error", err, "out", strings.TrimSpace(out))
	}
}

// syncWindowsUnderlayPins pins the exit's underlay IPs of one family via lan.
func syncWindowsUnderlayPins(v6 bool, publicKey string, lan lanRouteV4) {
	via := lan.via()
	reconcileUnderlayPins(v6, IGWUnderlayPinIPs(publicKey), func(net.IP) string { return via },
		canPruneUnderlayPins(publicKey), windowsPinOps)
}

// pinInternetGwHostRoutes reconciles LAN host routes for exit underlay IPs
// without changing 0.0.0.0/0. Safe to call repeatedly while exit routing is
// installed; pins follow a LAN gateway change.
func pinInternetGwHostRoutes(publicKey string) {
	nc := config.Netclient()
	if len(nc.CurrGwNmIP) > 0 && nc.CurrGwNmIP.To4() != nil {
		if lan, ok := lanDefaultRoute(false, nc.CurrGwNmIP); ok {
			nc.OriginalDefaultGatewayIp = lan.gw
			syncWindowsUnderlayPins(false, publicKey, lan)
		} else {
			slog.Debug("skip exit-node IPv4 host pin refresh; LAN gateway not found")
		}
	}
	if len(nc.CurrGwNmIP6) > 0 {
		if lan, ok := lanDefaultRoute(true, nc.CurrGwNmIP6); ok {
			nc.OriginalDefaultGatewayIp6 = lan.gw
			syncWindowsUnderlayPins(true, publicKey, lan)
		}
	}
}

// lanDefaultRouteV4 returns the underlay IPv4 default route; see lanDefaultRoute.
func lanDefaultRouteV4(overlayGw net.IP) (lanRouteV4, bool) {
	return lanDefaultRoute(false, overlayGw)
}

// lanDefaultRoute returns the underlay default route of one family, ignoring
// any default row that belongs to the netmaker interface or points at the
// overlay nexthop. Needed because once exit routing is installed the netmaker
// row has the lowest metric and would otherwise be picked as the "LAN" gateway.
func lanDefaultRoute(v6 bool, overlayGw net.IP) (lanRouteV4, bool) {
	var best lanRouteV4
	var bestMetric = math.MaxInt32
	nmIdx := -1
	if iface, err := net.InterfaceByName(ncutils.GetInterfaceName()); err == nil {
		nmIdx = iface.Index
	}
	showCmd, network := "netsh int ipv4 show route", IPv4Network
	orig := config.Netclient().OriginalDefaultGatewayIp
	if v6 {
		showCmd, network = "netsh int ipv6 show route", IPv6Network
		orig = config.Netclient().OriginalDefaultGatewayIp6
	}

	input, err := ncutils.RunCmd(showCmd, false)
	if err != nil {
		return best, false
	}
	lines := strings.FieldsFunc(input, func(r rune) bool { return r == '\r' || r == '\n' })
	for _, l := range lines {
		fields := strings.Fields(l)
		if len(fields) < 5 || !slices.Contains(fields, network) {
			continue
		}
		gw := net.ParseIP(strings.TrimSpace(fields[len(fields)-1]))
		// On-link rows carry an interface name here, not a usable nexthop.
		if gw == nil || (gw.To4() == nil) != v6 {
			continue
		}
		idx := strings.TrimSpace(fields[len(fields)-2])
		if nmIdx >= 0 && idx == strconv.Itoa(nmIdx) {
			continue
		}
		if len(overlayGw) > 0 && gw.Equal(overlayGw) {
			continue
		}
		metric, convErr := strconv.Atoi(strings.TrimSpace(fields[2]))
		if convErr != nil {
			metric = math.MaxInt32 - 1
		}
		// The remembered original gateway always wins over metric ordering.
		if len(orig) > 0 && gw.Equal(orig) {
			return lanRouteV4{ifaceIdx: idx, gw: gw, metric: strings.TrimSpace(fields[2])}, true
		}
		if metric < bestMetric {
			bestMetric = metric
			best = lanRouteV4{ifaceIdx: idx, gw: gw, metric: strings.TrimSpace(fields[2])}
		}
	}
	return best, best.gw != nil
}

// RestoreInternetGw - restore the old default gateway and delte the route to the Internet Gw's ip address
func RestoreInternetGw() (err error) {
	err = resetDefaultRoutesOnHost()
	if err == nil {
		GetIGWMonitor().Stop()
	}

	return err
}

func resetDefaultRoutesOnHost() error {
	var firstErr error
	curr := config.Netclient().CurrGwNmIP
	curr6 := config.Netclient().CurrGwNmIP6
	needV4 := curr != nil && len(curr) > 0 && curr.To4() != nil
	needV6 := (curr6 != nil && len(curr6) > 0) || (curr != nil && len(curr) > 0 && curr.To4() == nil)
	if needV4 {
		if err := restoreInternetGwV4(); err != nil {
			firstErr = err
		}
		// IPv4-only exit may have installed IPv6 divert with no CurrGwNmIP6.
		// When a real gw6 was also set, restoreInternetGwV6 removes the same
		// on-link ::/0 — clearIPv6LeakOnIGW is idempotent either way.
		if !needV6 {
			clearIPv6LeakOnIGW()
		}
	}
	if needV6 {
		if err := restoreInternetGwV6(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// restoreInternetGwV6 - restore the old default gateway and delte the route to the Internet Gw's ip address
func restoreInternetGwV6() (err error) {
	if err := deleteWindowsIGWDefaultRoute(true, igwNexthopForFamily(true)); err != nil {
		slog.Error("Failed to delete IPv6 exit route, please delete it manually", "error", err.Error())
		return err
	}

	//get current default gateway route
	gwRoute, err := getDefaultGateway("v6")
	if err != nil || len(gwRoute) == 0 {
		slog.Error("no default gateway found, please run command route -n to check in the route table", "error", errString(err))
	} else {
		//if default gateway metric is 0, then reset it to 50
		ipString := strings.TrimSpace(gwRoute[len(gwRoute)-1])
		metric := strings.TrimSpace(gwRoute[2])
		if metric == "50" {
			//set the original gateway metric to 50
			setGwCmd := fmt.Sprintf("netsh int ipv6 set route %s interface=%s nexthop=%s store=active metric=0", IPv6Network, strings.TrimSpace(gwRoute[len(gwRoute)-2]), ipString)

			_, err = ncutils.RunCmd(setGwCmd, true)
			if err != nil {
				slog.Error("Failed to set original gateway route metric", "error", err.Error())
				slog.Error("please change the metric to 0 manually to avoid issue", "error")
				slog.Error("netsh int ipv6 set route ::/0 interface=<Idx> nexthop=<ipv6 address> store=active metric=0", "error")
			}
		}
	}

	removeUnderlayPins(true, windowsPinOps)

	config.Netclient().CurrGwNmIP6 = net.ParseIP("")
	if curr := config.Netclient().CurrGwNmIP; curr != nil && curr.To4() == nil {
		config.Netclient().CurrGwNmIP = net.ParseIP("")
	}
	return config.WriteNetclientConfig()
}

// restoreInternetGwV4 - restore the old default gateway and delte the route to the Internet Gw's ip address
func restoreInternetGwV4() (err error) {
	if err := deleteWindowsIGWDefaultRoute(false, igwNexthopForFamily(false)); err != nil {
		slog.Error("Failed to delete IPv4 exit route, please delete it manually", "error", err.Error())
		return err
	}

	// Restore the LAN default route to metric 0 (exit setup demoted it to 50).
	if lan, ok := lanDefaultRouteV4(config.Netclient().CurrGwNmIP); ok && lan.metric != "0" {
		setGwCmd := fmt.Sprintf("netsh int ipv4 set route %s interface=%s nexthop=%s store=active metric=0", IPv4Network, lan.ifaceIdx, lan.gw)
		if _, setErr := ncutils.RunCmd(setGwCmd, false); setErr != nil {
			slog.Error("Failed to restore original gateway route metric", "error", setErr.Error())
			slog.Error("please change the metric to 0 manually to avoid issue", "cmd", setGwCmd)
		}
	}

	removeUnderlayPins(false, windowsPinOps)

	config.Netclient().CurrGwNmIP = net.ParseIP("")
	return config.WriteNetclientConfig()
}

// NCIface.Close - closes the managed WireGuard interface
func (nc *NCIface) Close() {
	// Tear down the iface that is actually running — not the *desired* mode.
	// prepareTCPUplinkWireGuard may flip needTCPUplinkBind before SIGHUP.
	if UserspaceWGActive() {
		_ = nc.closeUserspaceWg()
	} else {
		wgMutex.Lock()
		if nc.Iface != nil {
			if err := nc.Iface.Close(); err != nil {
				logger.Log(0, "error closing netclient interface -", err.Error())
			}
		}
		wgMutex.Unlock()
	}

	// clean up egress range routes
	for i := range nc.Addresses {
		if nc.Addresses[i].Network.String() == "0.0.0.0/0" ||
			nc.Addresses[i].Network.String() == "::/0" {
			continue
		}
		if nc.Addresses[i].AddRoute {
			maskSize, _ := nc.Addresses[i].Network.Mask.Size()
			logger.Log(1, "removing egress range", fmt.Sprintf("%s/%d from nm interface", nc.Addresses[i].IP.String(), maskSize))
			cmd := fmt.Sprintf("route delete %s", nc.Addresses[i].IP.String())
			_, err := ncutils.RunCmd(cmd, false)
			if err != nil {
				logger.Log(0, "failed to remove egress range", nc.Addresses[i].IP.String())
			}
		}
	}
}

// NCIface.SetMTU - sets the MTU of the windows WireGuard Iface adapter
func (nc *NCIface) SetMTU() error {
	if nc.MTU <= 0 {
		return nil
	}
	if UserspaceWGActive() {
		for _, family := range []string{"ipv4", "ipv6"} {
			cmd := fmt.Sprintf(`netsh interface %s set subinterface "%s" mtu=%d store=active`, family, nc.Name, nc.MTU)
			if _, err := ncutils.RunCmd(cmd, false); err != nil {
				slog.Warn("failed to set userspace iface MTU", "family", family, "error", err)
			}
		}
		return nil
	}
	luid := nc.Iface.(*driver.Adapter).LUID()
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		row, err := luid.IPInterface(family)
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			continue
		}
		if err != nil {
			slog.Warn("failed to read WireGuardNT iface", "family", family, "error", err)
			continue
		}
		row.NLMTU = uint32(nc.MTU)
		if err := row.Set(); err != nil {
			slog.Warn("failed to set WireGuardNT iface MTU", "family", family, "error", err)
		}
	}
	return nil
}

// DeleteOldInterface - removes named interface
func DeleteOldInterface(iface string) {
	logger.Log(0, "deleting interface", iface)
	if _, err := ncutils.RunCmd("wireguard.exe /uninstalltunnelservice "+iface, true); err != nil {
		logger.Log(1, err.Error())
	}
}

func isEconnRefused(err error) bool {
	if err == nil {
		return false
	}
	var winerrno windows.Errno
	if errors.As(err, &winerrno) && errors.Is(winerrno, windows.WSAECONNREFUSED) {
		return true
	}
	// net.DialTimeout on Windows often wraps the errno so errors.As misses it.
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused")
}

func isNetshElementNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "element not found") || strings.Contains(msg, "cannot find")
}

// isNetshNotFound reports whether netsh failed only because the route was absent.
// RunCmd often returns err="exit status 1" with the real text only in stdout/stderr.
func isNetshNotFound(err error, out string) bool {
	if isNetshElementNotFound(err) {
		return true
	}
	msg := strings.ToLower(out)
	return strings.Contains(msg, "element not found") || strings.Contains(msg, "cannot find the file")
}

// isNetshAlreadyExists reports whether an add failed only because the route was
// already present, which is equivalent to success for our purposes.
func isNetshAlreadyExists(out string) bool {
	return strings.Contains(strings.ToLower(out), "already exists")
}

// errString renders an error for logging without panicking on nil.
func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// resolvingMetricTTL bounds how long a probed metric is reused. The probe spawns
// a PowerShell process per DNS server and resolves through each one, which costs
// tens of seconds on some hosts — far too long to repeat for every iface rebuild.
const resolvingMetricTTL = 5 * time.Minute

var resolvingMetric struct {
	sync.Mutex
	value uint32
	at    time.Time
}

func cachedResolvingInterfaceMetric() (uint32, error) {
	resolvingMetric.Lock()
	defer resolvingMetric.Unlock()
	if resolvingMetric.value != 0 && time.Since(resolvingMetric.at) < resolvingMetricTTL {
		return resolvingMetric.value, nil
	}
	metric, err := getResolvingInterfaceMetric()
	if err != nil {
		return 0, err
	}
	resolvingMetric.value = metric
	resolvingMetric.at = time.Now()
	return metric, nil
}

func getResolvingInterfaceMetric() (uint32, error) {
	testDomain := "netmaker.io"

	output, err := runPSCommand("Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceIndex, ServerAddresses | ConvertTo-Json")
	if err != nil {
		return 0, err
	}

	type dnsEntry struct {
		InterfaceIndex  int      `json:"InterfaceIndex"`
		ServerAddresses []string `json:"ServerAddresses"`
	}

	var entries []dnsEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &entries); err != nil {
		return 0, err
	}

	var lowest uint32 = math.MaxUint32
	for _, entry := range entries {
		for _, dnsServer := range entry.ServerAddresses {
			resolveOut, err := runPSCommand(fmt.Sprintf(
				"Resolve-DnsName '%s' -Server '%s' -Type A -ErrorAction SilentlyContinue",
				testDomain, dnsServer))
			if err == nil && strings.Contains(resolveOut, testDomain) {
				metricOut, err := runPSCommand(fmt.Sprintf(
					"(Get-NetIPInterface -InterfaceIndex %d -AddressFamily IPv4).InterfaceMetric",
					entry.InterfaceIndex))
				if err != nil {
					return 0, err
				}

				metric, err := strconv.ParseUint(strings.TrimSpace(metricOut), 10, 32)
				if err != nil {
					return 0, err
				}

				if lowest > uint32(metric) {
					lowest = uint32(metric)
				}
			}
		}
	}

	if lowest == math.MaxUint32 {
		return 0, fmt.Errorf("no interface found that could resolve %s", testDomain)
	}

	return lowest, nil
}

func runPSCommand(command string) (string, error) {
	cmd := exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command)
	out, err := cmd.Output()
	return string(out), err
}
