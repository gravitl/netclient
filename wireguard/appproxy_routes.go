package wireguard

import (
	"net"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/internal/appproxy"
	proxy "github.com/gravitl/proxy/appproxy"
)

var appProxyRouteInstalled bool

// SetAppProxyRoutes installs the aggregate synthetic prefix on the existing TUN.
func SetAppProxyRoutes() {
	if !appproxy.Consuming() {
		RemoveAppProxyRoutes()
		return
	}
	_, ipnet, err := net.ParseCIDR(proxy.SuggestedIPv4Prefix.String())
	if err != nil || ipnet == nil {
		return
	}
	addr := ifaceAddress{Network: *ipnet, AddRoute: true, Metric: EgressRouteMetric}
	nodes := config.GetNodes()
	if len(nodes) > 1 {
		for _, n := range nodes {
			if n.Connected && n.Address.IP != nil {
				addr.IP = n.Address.IP
				addr.GwIP = n.Address.IP
				break
			}
		}
	}
	_ = SetRoutes([]ifaceAddress{addr})
	appProxyRouteInstalled = true
}

// RemoveAppProxyRoutes deletes the synthetic aggregate route.
func RemoveAppProxyRoutes() {
	if !appProxyRouteInstalled {
		return
	}
	_, ipnet, err := net.ParseCIDR(proxy.SuggestedIPv4Prefix.String())
	if err != nil || ipnet == nil {
		return
	}
	RemoveRoutes([]ifaceAddress{{Network: *ipnet, AddRoute: true, Metric: EgressRouteMetric}})
	appProxyRouteInstalled = false
}
