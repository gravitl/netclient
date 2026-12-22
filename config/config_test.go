package config

import (
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gopkg.in/yaml.v3"
)

func TestHostPeersSnapshot(t *testing.T) {
	prev := HostPeersSnapshot()
	t.Cleanup(func() { UpdateHostPeers(prev) })

	peers := []wgtypes.PeerConfig{{
		AllowedIPs: []net.IPNet{{
			IP:   net.ParseIP("10.0.0.0"),
			Mask: net.CIDRMask(8, 32),
		}},
	}}
	UpdateHostPeers(peers)
	snap := HostPeersSnapshot()
	assert.Len(t, snap, 1)
	assert.Equal(t, "10.0.0.0/8", snap[0].AllowedIPs[0].String())

	// Snapshot must not share the backing array with the live slice.
	UpdateHostPeers(nil)
	assert.Len(t, snap, 1, "snapshot unchanged after UpdateHostPeers(nil)")
	assert.Nil(t, HostPeersSnapshot())
}

func TestConcurrentHostPortUpdates(t *testing.T) {
	defer UpdateNetclient(*Netclient())
	probe, free, persist := probeHostPort, hostPortFree, persistHost
	t.Cleanup(func() { probeHostPort, hostPortFree, persistHost = probe, free, persist })
	var initial Config
	initial.ListenPort = 10001
	UpdateNetclient(initial)
	probeHostPort = func(string) (int, error) {
		if hostUpdateMutex.TryLock() {
			hostUpdateMutex.Unlock()
			t.Error("port probe outside serialized host update")
		}
		return initial.ListenPort, nil
	}
	persistHost = func() error { return nil }
	first, second := initial.Host, initial.Host
	first.ListenPort, second.ListenPort = 10002, 10003
	started, done := make(chan struct{}), make(chan struct{})
	hostPortFree = func(port int) bool {
		if port == first.ListenPort {
			// Let the next update arrive while the first port check is pending.
			go func() {
				close(started)
				UpdateHost(&second)
				close(done)
			}()
			<-started
		}
		return true
	}
	_, restart, _ := UpdateHost(&first)
	<-done
	assert.True(t, restart)
	assert.Equal(t, initial.ListenPort, second.ListenPort)
	assert.Equal(t, initial.ListenPort, HostSnapshot().ListenPort)
}

func TestCheckInDuringHostUpdate(t *testing.T) {
	defer UpdateNetclient(*Netclient())
	UpdateNetclient(Config{})
	before := HostSnapshot()
	next, settings := before, before
	settings.DefaultInterface = "uplink"
	settings.CountryCode = "ZZ"
	settings.EndpointIP = net.ParseIP("192.0.2.2")
	settings.EndpointIPv6 = net.ParseIP("2001:db8::2")
	done := make(chan struct{})
	go func() {
		var server Config
		mergeHost(&server.Host)
		close(done)
	}()
	ApplyHostSettings(before, settings)
	<-done
	mergeHost(&next)
	assert.Equal(t, settings.EndpointIP, HostSnapshot().EndpointIP)
	assert.Equal(t, settings.EndpointIPv6, HostSnapshot().EndpointIPv6)

	next.IsStatic = true
	next.EndpointIP = net.ParseIP("192.0.2.1")
	next.EndpointIPv6 = net.ParseIP("2001:db8::1")
	next.ListenPort = 10003
	mergeHost(&next)
	ApplyHostSettings(before, settings)
	got := HostSnapshot()
	assert.Equal(t, next.ListenPort, got.ListenPort)
	assert.Equal(t, next.EndpointIP, got.EndpointIP)
	assert.Equal(t, next.EndpointIPv6, got.EndpointIPv6)
	assert.Equal(t, "uplink", got.DefaultInterface)
	assert.Equal(t, "ZZ", got.CountryCode)
}

func TestReadNetclientConfig(t *testing.T) {
	var err error
	type ConfigMin struct {
		Test      bool                                   `yaml:"test"`
		HostPeers map[string][]struct{ UpdateOnly bool } `yaml:"peers"`
	}
	empty := ConfigMin{}
	existing := ConfigMin{
		HostPeers: map[string][]struct{ UpdateOnly bool }{
			"foo1": {
				{UpdateOnly: true},
			},
		},
	}
	data := "test: true\npeers:\n  foo2:\n    - UpdateOnly: false"

	// test empty config
	err = yaml.NewDecoder(strings.NewReader(data)).Decode(&empty)
	assert.NoError(t, err)
	assert.True(t, empty.Test)
	assert.NotEmpty(t, empty.HostPeers["foo2"])

	// test existing config
	assert.NotEmpty(t, existing.HostPeers["foo1"], "foo1 existing before Decode")
	err = yaml.NewDecoder(strings.NewReader(data)).Decode(&existing)
	assert.NoError(t, err)
	assert.True(t, existing.Test)
	// "foo1" tags along from before `Decode`
	assert.NotEmpty(t, existing.HostPeers["foo1"], "foo1 exists after Decode")
	assert.NotEmpty(t, existing.HostPeers["foo2"])
}

// Only the no-stamp path is exercised: clearing a real stamp persists to the
// on-disk netclient config.
func TestClearNetclientTenantIDNoStamp(t *testing.T) {
	netclientCfgMutex.Lock()
	prev := netclient.TenantID
	netclient.TenantID = "  "
	netclientCfgMutex.Unlock()
	t.Cleanup(func() {
		netclientCfgMutex.Lock()
		netclient.TenantID = prev
		netclientCfgMutex.Unlock()
	})

	assert.False(t, ClearNetclientTenantID())
}
