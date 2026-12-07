package wireguard

import (
	"net"
	"testing"

	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestSetHAActivePeer_changed(t *testing.T) {
	t.Cleanup(func() {
		egressRoutesCacheMutex.Lock()
		haActivePeerByRange = make(map[string]string)
		egressRoutesCacheMutex.Unlock()
	})

	assert.True(t, setHAActivePeer("10.0.0.0/8", "peer-a"))
	assert.False(t, setHAActivePeer("10.0.0.0/8", "peer-a"))
	assert.True(t, setHAActivePeer("10.0.0.0/8", "peer-b"))
	got := getHAActivePeerByRange()
	assert.Equal(t, "peer-b", got["10.0.0.0/8"])
}

func TestBuildEgressIfaceAddresses_filtersNonActiveHAPeer(t *testing.T) {
	t.Cleanup(func() {
		egressRoutesCacheMutex.Lock()
		haActivePeerByRange = make(map[string]string)
		egressRoutesCacheMutex.Unlock()
	})

	gwA := net.ParseIP("100.64.0.1")
	gwB := net.ParseIP("100.64.0.2")
	node := net.ParseIP("100.64.0.10")
	routes := []models.EgressNetworkRoutes{
		{
			PeerKey:      "peer-a",
			EgressGwAddr: net.IPNet{IP: gwA, Mask: net.CIDRMask(32, 32)},
			NodeAddr:     net.IPNet{IP: node, Mask: net.CIDRMask(16, 32)},
			EgressRangesWithMetric: []models.EgressRangeMetric{{
				Network:     "10.0.0.0/8",
				RouteMetric: 100,
			}},
		},
		{
			PeerKey:      "peer-b",
			EgressGwAddr: net.IPNet{IP: gwB, Mask: net.CIDRMask(32, 32)},
			NodeAddr:     net.IPNet{IP: node, Mask: net.CIDRMask(16, 32)},
			EgressRangesWithMetric: []models.EgressRangeMetric{{
				Network:     "10.0.0.0/8",
				RouteMetric: 200,
			}},
		},
	}

	all := buildEgressIfaceAddresses(routes, 2)
	require.Len(t, all, 2, "without HA active, both via-GW routes are installed")

	require.True(t, setHAActivePeer("10.0.0.0/8", "peer-b"))
	filtered := buildEgressIfaceAddresses(routes, 2)
	require.Len(t, filtered, 1, "HA active peer must own the only via-GW route")
	assert.True(t, filtered[0].GwIP.Equal(gwB), "nexthop must follow healthy HA peer")
}

func TestCheckIfEgressHAPeer_stripsNonActive(t *testing.T) {
	t.Cleanup(func() {
		egressRoutesCacheMutex.Lock()
		haActivePeerByRange = make(map[string]string)
		haEgressPeerCache = make(map[string][]net.IPNet)
		egressRoutesCacheMutex.Unlock()
	})

	activePriv, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	otherPriv, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	activeKey := activePriv.PublicKey()
	otherKey := otherPriv.PublicKey()

	_, ipnet, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)

	require.True(t, setHAActivePeer("10.0.0.0/8", activeKey.String()))

	haData := map[string][]egressPeer{
		"10.0.0.0/8": {
			{PeerKey: activeKey.String(), EgressRange: "10.0.0.0/8"},
			{PeerKey: otherKey.String(), EgressRange: "10.0.0.0/8"},
		},
	}

	other := &wgtypes.PeerConfig{
		PublicKey:  otherKey,
		AllowedIPs: []net.IPNet{*ipnet, {IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)}},
	}
	assert.True(t, checkIfEgressHAPeer(other, haData))
	for _, a := range other.AllowedIPs {
		assert.NotEqual(t, "10.0.0.0/8", a.String(), "non-active HA peer must lose egress CIDR")
	}

	active := &wgtypes.PeerConfig{
		PublicKey:  activeKey,
		AllowedIPs: []net.IPNet{{IP: net.ParseIP("100.64.0.1"), Mask: net.CIDRMask(32, 32)}},
	}
	assert.True(t, checkIfEgressHAPeer(active, haData))
	found := false
	for _, a := range active.AllowedIPs {
		if a.String() == "10.0.0.0/8" {
			found = true
		}
	}
	assert.True(t, found, "active HA peer must keep egress CIDR")
}

func TestRemoveIP(t *testing.T) {
	_, a, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	_, b, err := net.ParseCIDR("192.168.0.0/16")
	require.NoError(t, err)
	got := removeIP([]net.IPNet{*a, *b}, *a)
	require.Len(t, got, 1)
	assert.Equal(t, "192.168.0.0/16", got[0].String())
}
