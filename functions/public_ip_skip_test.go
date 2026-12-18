package functions

import (
	"net"
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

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
