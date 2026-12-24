package functions

import (
	"errors"
	"net"
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestCheckInCommitsAfterDiscovery(t *testing.T) {
	defer config.UpdateNetclient(*config.Netclient())
	ip4, ip6 := config.HostPublicIP, config.HostPublicIP6
	server, previous := config.CurrServer, config.Servers
	nodes, servers := checkInReadNodes, checkInReadServers
	interfaces, gateway, write := checkInInterfaces, checkInDefault, checkInWrite
	t.Cleanup(func() {
		config.HostPublicIP, config.HostPublicIP6 = ip4, ip6
		config.CurrServer, config.Servers = server, previous
		checkInReadNodes, checkInReadServers = nodes, servers
		checkInInterfaces, checkInDefault, checkInWrite = interfaces, gateway, write
	})
	// An active exit suppresses the geolocation request.
	config.UpdateNetclient(config.Config{CurrGwNmIP: net.ParseIP("192.0.2.1")})
	config.HostPublicIP, config.HostPublicIP6 = net.ParseIP("192.0.2.2"), net.ParseIP("2001:db8::2")
	config.CurrServer = "checkin.example.com"
	config.Servers = map[string]config.Server{config.CurrServer: {}}
	checkInReadNodes = func() error { return nil }
	checkInReadServers = checkInReadNodes
	checkInInterfaces = func() ([]schema.Iface, error) {
		assert.Nil(t, config.HostSnapshot().EndpointIP)
		assert.Nil(t, config.HostSnapshot().EndpointIPv6)
		return []schema.Iface{{}}, nil
	}
	checkInDefault = func() (string, error) { return "", nil }
	stop := errors.New("stop before publication")
	checkInWrite = func() error { return stop }
	require.ErrorIs(t, UpdateHostSettings(true), stop)
	assert.Len(t, config.HostSnapshot().Interfaces, 1)
	assert.Equal(t, config.HostPublicIP, config.HostSnapshot().EndpointIP)
	assert.Equal(t, config.HostPublicIP6, config.HostSnapshot().EndpointIPv6)
}

func TestHostPeerHasDefaultRoute(t *testing.T) {
	prev := config.Netclient()
	require.NotNil(t, prev)
	t.Cleanup(func() {
		config.UpdateHostPeers(prev.HostPeers)
	})

	config.UpdateHostPeers([]wgtypes.PeerConfig{{
		AllowedIPs: []net.IPNet{{
			IP:   net.ParseIP("10.0.0.0"),
			Mask: net.CIDRMask(8, 32),
		}},
	}})
	assert.False(t, hostPeerHasDefaultRoute())

	config.UpdateHostPeers([]wgtypes.PeerConfig{{
		AllowedIPs: []net.IPNet{{
			IP:   net.ParseIP("0.0.0.0"),
			Mask: net.CIDRMask(0, 32),
		}},
	}})
	assert.True(t, hostPeerHasDefaultRoute())

	config.UpdateHostPeers([]wgtypes.PeerConfig{{
		AllowedIPs: []net.IPNet{{
			IP:   net.ParseIP("::"),
			Mask: net.CIDRMask(0, 128),
		}},
	}})
	assert.True(t, hostPeerHasDefaultRoute())
}

func TestStunMatchesHostPeerEndpoint(t *testing.T) {
	prev := config.Netclient()
	require.NotNil(t, prev)
	t.Cleanup(func() {
		config.UpdateHostPeers(prev.HostPeers)
	})

	exitIP := net.ParseIP("142.93.153.251")
	sameNATIP := net.ParseIP("41.227.232.114")

	// Exit peer: default route + matching underlay → discard STUN.
	config.UpdateHostPeers([]wgtypes.PeerConfig{{
		Endpoint: &net.UDPAddr{IP: exitIP, Port: 51821},
		AllowedIPs: []net.IPNet{{
			IP:   net.ParseIP("0.0.0.0"),
			Mask: net.CIDRMask(0, 32),
		}},
	}})
	assert.True(t, stunMatchesHostPeerEndpoint(exitIP))
	assert.False(t, stunMatchesHostPeerEndpoint(sameNATIP))
	assert.False(t, stunMatchesHostPeerEndpoint(nil))

	// Same public IP on a non-exit peer must not discard STUN.
	config.UpdateHostPeers([]wgtypes.PeerConfig{{
		Endpoint: &net.UDPAddr{IP: sameNATIP, Port: 51821},
		AllowedIPs: []net.IPNet{{
			IP:   net.ParseIP("10.101.0.0"),
			Mask: net.CIDRMask(16, 32),
		}},
	}})
	assert.False(t, stunMatchesHostPeerEndpoint(sameNATIP))
}
