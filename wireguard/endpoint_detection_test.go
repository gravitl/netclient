package wireguard

import (
	"net"
	"testing"

	"github.com/gravitl/netclient/cache"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func clearEndpointCache() {
	cache.EndpointCache.Range(func(k, _ any) bool {
		cache.EndpointCache.Delete(k)
		return true
	})
}

func TestEndpointDetectionSkipCIDRs_includesEgress(t *testing.T) {
	prev := GetEgressRoutesFromCache()
	t.Cleanup(func() {
		SetEgressRoutesInCache(prev)
		clearEndpointCache()
	})
	clearEndpointCache()

	_, allowed, err := net.ParseCIDR("100.64.0.1/32")
	require.NoError(t, err)
	SetEgressRoutesInCache([]models.EgressNetworkRoutes{{
		EgressRangesWithMetric: []models.EgressRangeMetric{{
			Network:     "10.114.0.0/20",
			RouteMetric: 256,
		}},
	}})

	cidrs := EndpointDetectionSkipCIDRs([]net.IPNet{*allowed})
	assert.True(t, IPCoveredByCIDRs(net.ParseIP("10.114.0.12"), cidrs))
	assert.True(t, IPCoveredByCIDRs(net.ParseIP("100.64.0.1"), cidrs))
	assert.False(t, IPCoveredByCIDRs(net.ParseIP("192.168.1.5"), cidrs))
}

func TestIsMeshRoutedEndpointIP_egressOnly(t *testing.T) {
	prev := GetEgressRoutesFromCache()
	t.Cleanup(func() {
		SetEgressRoutesInCache(prev)
		clearEndpointCache()
	})
	clearEndpointCache()

	SetEgressRoutesInCache([]models.EgressNetworkRoutes{{
		EgressRangesWithMetric: []models.EgressRangeMetric{{
			Network: "10.114.0.0/20",
		}},
	}})
	assert.True(t, IsMeshRoutedEndpointIP(net.ParseIP("10.114.0.9"), nil))
	assert.False(t, IsMeshRoutedEndpointIP(net.ParseIP("10.0.0.1"), nil))
}

func TestDropMeshRoutedEndpointCache_clearsStickyLAN(t *testing.T) {
	prevRoutes := GetEgressRoutesFromCache()
	prevNC := config.Netclient()
	t.Cleanup(func() {
		SetEgressRoutesInCache(prevRoutes)
		if prevNC != nil {
			config.UpdateNetclient(*prevNC)
		}
		clearEndpointCache()
	})
	clearEndpointCache()
	config.UpdateNetclient(config.Config{})

	// Set egress without going through SetEgressRoutesInCache scrub side effects
	// on unrelated cache entries: seed cache after setting routes.
	egressRoutesCacheMutex.Lock()
	egressRoutes = []models.EgressNetworkRoutes{{
		EgressRangesWithMetric: []models.EgressRangeMetric{{
			Network: "10.114.0.0/20",
		}},
	}}
	egressRoutesCacheMutex.Unlock()

	bad := &net.UDPAddr{IP: net.ParseIP("10.114.0.12"), Port: 51821}
	okEP := &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 51821}
	cache.EndpointCache.Store("bad-peer", cache.EndpointCacheValue{Endpoint: bad})
	cache.EndpointCache.Store("lan-peer", cache.EndpointCacheValue{Endpoint: okEP})

	dropped := DropMeshRoutedEndpointCache(nil)
	assert.Contains(t, dropped, "bad-peer")
	assert.NotContains(t, dropped, "lan-peer")
	_, badStill := cache.EndpointCache.Load("bad-peer")
	assert.False(t, badStill)
	_, lanStill := cache.EndpointCache.Load("lan-peer")
	assert.True(t, lanStill)
}

func resetEndpointDetection(t *testing.T) {
	peers, info, gen := config.HostPeersSnapshot(), lastPeerHostInfo, hostPeersGen
	allowed := lastAllowedIPs
	lastPeerHostInfo = nil
	t.Cleanup(func() {
		config.UpdateHostPeers(peers)
		lastPeerHostInfo, hostPeersGen, lastAllowedIPs = info, gen, allowed
		clearEndpointCache()
		cache.SkipEndpointCache.Range(func(k, _ any) bool {
			cache.SkipEndpointCache.Delete(k)
			return true
		})
	})
	clearEndpointCache()
}

func TestUpdateHostPeersRemoved(t *testing.T) {
	resetEndpointDetection(t)
	priv, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	keepPriv, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	removedPK := priv.PublicKey()
	keepPK := keepPriv.PublicKey()

	ep := &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 51821}
	cache.EndpointCache.Store(removedPK.String(), cache.EndpointCacheValue{Endpoint: ep})
	cache.EndpointCache.Store(keepPK.String(), cache.EndpointCacheValue{Endpoint: ep})
	cache.SkipEndpointCache.Store(removedPK.String(), 2)
	cache.SkipEndpointCache.Store(keepPK.String(), 1)

	UpdateHostPeers([]wgtypes.PeerConfig{
		{PublicKey: removedPK, Remove: true},
		{PublicKey: keepPK, Remove: false},
	}, nil)

	_, removedEP := cache.EndpointCache.Load(removedPK.String())
	_, keepEP := cache.EndpointCache.Load(keepPK.String())
	_, removedSkip := cache.SkipEndpointCache.Load(removedPK.String())
	_, keepSkip := cache.SkipEndpointCache.Load(keepPK.String())
	assert.False(t, removedEP)
	assert.True(t, keepEP)
	assert.False(t, removedSkip)
	assert.True(t, keepSkip)
}

func TestPendingDetectionAfterPull(t *testing.T) {
	resetEndpointDetection(t)
	pull := models.HostPull{Peers: []wgtypes.PeerConfig{{PublicKey: wgtypes.Key{1}}}}
	pull.ServerConfig.EndpointDetection = true
	gen := UpdateHostPeers(pull.Peers, nil)
	UpdatePulledPeers(pull)
	assert.True(t, HostPeersCurrent(gen), "pull did not schedule a replacement pass")
	pull.Peers[0].AllowedIPs = []net.IPNet{{IP: net.ParseIP("192.0.2.0"), Mask: net.CIDRMask(24, 32)}}
	UpdatePulledPeers(pull)
	assert.False(t, HostPeersCurrent(gen), "pending pass has stale exclusions")
}

func TestDropStaleEndpointCaches(t *testing.T) {
	pk, otherPK := wgtypes.Key{1}, wgtypes.Key{2}
	eth0 := schema.Iface{Name: "eth0", Address: net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}
	eth1 := schema.Iface{Name: "eth1", Address: net.IPNet{IP: net.ParseIP("198.51.100.20"), Mask: net.CIDRMask(24, 32)}}
	peers := []wgtypes.PeerConfig{{PublicKey: pk}, {PublicKey: otherPK}}
	prev := models.HostNetworkInfo{ListenPort: 51821, Interfaces: []schema.Iface{eth0, eth1}}

	cases := []struct {
		name     string
		peers    []wgtypes.PeerConfig
		info     models.HostInfoMap
		wantKept bool
		startup  bool // no earlier update: entries are cached before the first one
	}{
		{"unchanged state keeps", peers, models.HostInfoMap{pk.String(): prev}, true, false},
		{"interfaces reordered keep", peers, models.HostInfoMap{pk.String(): {ListenPort: 51821, Interfaces: []schema.Iface{eth1, eth0}}}, true, false},
		{"listen port change drops", peers, models.HostInfoMap{pk.String(): {ListenPort: 14026, Interfaces: []schema.Iface{eth0, eth1}}}, false, false},
		{"duplicate does not mask loss", peers, models.HostInfoMap{pk.String(): {ListenPort: 51821, Interfaces: []schema.Iface{eth0, eth0}}}, false, false},
		{"interfaces change drops", peers, models.HostInfoMap{pk.String(): {ListenPort: 51821, Interfaces: []schema.Iface{eth0}}}, false, false},
		{"absent from update drops", []wgtypes.PeerConfig{{PublicKey: otherPK}}, models.HostInfoMap{pk.String(): prev}, false, false},
		{"removed peer drops", []wgtypes.PeerConfig{{PublicKey: pk, Remove: true}, {PublicKey: otherPK}}, models.HostInfoMap{pk.String(): prev}, false, false},
		{"startup state keeps", peers, models.HostInfoMap{pk.String(): prev}, true, true},
		{"startup absent drops", []wgtypes.PeerConfig{{PublicKey: otherPK}}, models.HostInfoMap{pk.String(): prev}, false, true},
		{"startup removed drops", []wgtypes.PeerConfig{{PublicKey: pk, Remove: true}, {PublicKey: otherPK}}, models.HostInfoMap{pk.String(): prev}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetEndpointDetection(t)
			var firstGen uint64
			if !tc.startup {
				// The update the detection below runs under.
				firstGen = UpdateHostPeers(peers, models.HostInfoMap{pk.String(): prev})
			}
			ep := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 51821}
			cache.EndpointCache.Store(pk.String(), cache.EndpointCacheValue{Endpoint: ep})
			cache.EndpointCache.Store(otherPK.String(), cache.EndpointCacheValue{Endpoint: ep})
			cache.SkipEndpointCache.Store(pk.String(), 2)
			gen := UpdateHostPeers(tc.peers, tc.info)
			assert.Equal(t, tc.peers, config.HostPeersSnapshot(), "host peers set with the compared info")
			assert.False(t, HostPeersCurrent(firstGen), "previous generation is no longer current")
			assert.True(t, HostPeersCurrent(gen))
			_, cachedEP := cache.EndpointCache.Load(pk.String())
			_, cachedSkip := cache.SkipEndpointCache.Load(pk.String())
			_, otherEP := cache.EndpointCache.Load(otherPK.String())
			assert.Equal(t, tc.wantKept, cachedEP, "cached endpoint")
			assert.Equal(t, tc.wantKept, cachedSkip, "skip counter")
			assert.True(t, otherEP, "unchanged peer entry must stay")
		})
	}
}
