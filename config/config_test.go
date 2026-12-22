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

func TestMergeHostIdentityAfterPartialSample(t *testing.T) {
	netclientCfgMutex.Lock()
	before := netclient.Host
	netclient.SerialNumber = "board"
	netclient.EntraDeviceID = "device"
	netclient.HardwareUUID = "uuid"
	netclientCfgMutex.Unlock()
	t.Cleanup(func() {
		netclientCfgMutex.Lock()
		netclient.Host = before
		netclientCfgMutex.Unlock()
	})

	start := HostIdentity()
	fresh := start
	fresh.SerialNumber, fresh.EntraDeviceID, fresh.HardwareUUID = "product", "new-device", "new-uuid"
	got, changed := MergeHostIdentity(start, fresh)
	assert.True(t, changed)
	assert.Equal(t, fresh, got)

	late := start
	late.SerialNumber, late.EntraDeviceID, late.HardwareUUID = "late", "late-device", "late-uuid"
	for _, sample := range []Config{{Host: start}, {Host: late}, {}} {
		got, changed = MergeHostIdentity(start, sample.Host)
		assert.False(t, changed)
		assert.Equal(t, fresh, got)
		assert.Equal(t, fresh, HostIdentity())
	}
	_, changed = MergeHostIdentity(fresh, Config{}.Host)
	assert.False(t, changed)
	assert.Equal(t, fresh, HostIdentity())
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
