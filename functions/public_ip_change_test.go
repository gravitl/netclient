package functions

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/stretchr/testify/assert"
)

// Each case runs one public IP check in Checkin, on a fake clock.
func TestCheckinPublicIP(t *testing.T) {
	const v4, otherV4 = "198.51.100.7", "203.0.113.9"
	const v6, rotatedV6, otherV6 = "2001:db8:1:2::10", "2001:db8:1:2:a:b:c:d", "2001:db8:1:3::10"
	tests := []struct {
		name                                string
		probe4, probe6                      string // "" finds nothing
		uplink4, uplink6                    bool
		retry6                              string // what the retries for IPv6 find
		want4, want6                        string
		probes, checks, publishes, restarts int
	}{
		{"both found", v4, v6, true, true, "", v4, v6, 2, 0, 0, 0},
		{"IPv6 missed, uplink address left", v4, "", true, true, "", v4, v6, 2, 1, 0, 0},
		{"IPv4 missed, uplink address left", "", v6, true, true, "", v4, v6, 2, 1, 0, 0},
		{"IPv6 missed, no uplink address", v4, "", true, false, "", v4, "", 5, 1, 1, 1},
		{"IPv4 missed, no uplink address", "", v6, false, true, "", "", v6, 5, 1, 1, 1},
		{"IPv6 found by a retry", v4, "", true, false, v6, v4, v6, 3, 1, 0, 0},
		{"both missed, uplink addresses left", "", "", true, true, "", v4, v6, 2, 2, 0, 0},
		{"both missed, only IPv6 uplink left", "", "", false, true, "", v4, v6, 5, 2, 0, 0},
		{"IPv4 changed, IPv6 missed", otherV4, "", true, true, "", otherV4, v6, 2, 1, 1, 1},
		{"IPv6 rotated within the /64", v4, rotatedV6, true, true, "", v4, rotatedV6, 2, 0, 1, 0},
		{"IPv6 /64 changed", v4, otherV6, true, true, "", v4, otherV6, 2, 0, 1, 1},
	}
	server, ip4, ip6, peers := config.CurrServer, config.HostPublicIP, config.HostPublicIP6, config.HostPeersSnapshot()
	ipTick, metricTick, probe, uplink, publish, restart := ipTicker, metricTicker, probePublicIP, hasUplinkAddr, publishHostSettings, hardRestart
	t.Cleanup(func() {
		config.UpdateHostPeers(peers)
		config.CurrServer, config.HostPublicIP, config.HostPublicIP6 = server, ip4, ip6
		ipTicker, metricTicker, probePublicIP, hasUplinkAddr, publishHostSettings, hardRestart = ipTick, metricTick, probe, uplink, publish, restart
	})
	config.UpdateHostPeers(nil)          // a default route peer turns the check off
	config.CurrServer = "public-ip-test" // unknown, so Checkin contacts no server
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				config.HostPublicIP, config.HostPublicIP6 = net.ParseIP(v4), net.ParseIP(v6)
				var probes, checks, publishes, restarts int
				probePublicIP = func(proto, _ int) (net.IP, int, string) {
					probes++
					if proto == 6 && probes > 2 {
						return net.ParseIP(tt.retry6), 0, ""
					}
					return net.ParseIP(map[int]string{4: tt.probe4, 6: tt.probe6}[proto]), 0, ""
				}
				hasUplinkAddr = func(proto int) bool { checks++; return map[int]bool{4: tt.uplink4, 6: tt.uplink6}[proto] }
				publishHostSettings = func(bool) error { publishes++; return nil }
				hardRestart = func() error { restarts++; return nil }
				// The check runs every 15 seconds, so once before the timeout.
				ctx, cancel := context.WithTimeout(t.Context(), 29*time.Second)
				defer cancel()
				var wg sync.WaitGroup
				wg.Add(1)
				Checkin(ctx, &wg)
				assert.Equal(t, []net.IP{net.ParseIP(tt.want4), net.ParseIP(tt.want6)}, []net.IP{config.HostPublicIP, config.HostPublicIP6})
				assert.Equal(t, []int{tt.probes, tt.checks, tt.publishes, tt.restarts}, []int{probes, checks, publishes, restarts}, "probes, uplink checks, publishes, restarts")
			})
		})
	}
}
