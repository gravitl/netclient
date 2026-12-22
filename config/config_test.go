package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netmaker/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

var replacedConfig = Config{Host: schema.Host{ID: uuid.New(), Name: "one.example.com"}}
var nextConfig = Config{Host: schema.Host{ID: replacedConfig.ID, Name: "two.example.com"}}

// A reader must never see a gap between versions.
func TestWriteAtomicKeepsTheFileWhileReplacing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "netclient.json")
	require.NoError(t, WriteJSONAtomic(file, replacedConfig, file+".lck", 0700))
	previous, err := os.ReadFile(file)
	require.NoError(t, err)
	require.NoError(t, WriteJSONAtomic(file, nextConfig, file+".lck", 0700))
	backup, err := os.ReadFile(file + ".bak")
	require.NoError(t, err)
	assert.Equal(t, string(previous), string(backup), "the backup keeps the previous version")
	var reader sync.WaitGroup
	reader.Go(func() {
		for t.Context().Err() == nil {
			if _, err := os.Stat(file); !assert.NoError(t, err, "netclient.json must remain visible during replacement") {
				return
			}
		}
	})
	t.Cleanup(reader.Wait)
	for i := 0; i < 1000; i++ {
		require.NoError(t, WriteJSONAtomic(file, nextConfig, file+".lck", 0700))
	}
}

func TestWriteAtomicKeepsGoodBackup(t *testing.T) {
	for _, tc := range []struct {
		current  string
		versions []Config
	}{
		{"", []Config{replacedConfig}},
		{"", []Config{{}, replacedConfig}}, // Startup initializes an empty host.
		{"{", []Config{replacedConfig}},
		{`{"name":[]}`, []Config{replacedConfig}},
	} {
		file := filepath.Join(t.TempDir(), "netclient.json")
		if tc.current != "" {
			require.NoError(t, os.WriteFile(file, []byte(tc.current), 0700))
		}
		backup := []byte(`{"name":"one.example.com"}`)
		require.NoError(t, os.WriteFile(file+".bak", backup, 0700))
		for _, version := range tc.versions {
			require.NoError(t, WriteJSONAtomic(file, version, file+".lck", 0700))
			got, err := os.ReadFile(file + ".bak")
			require.NoError(t, err)
			assert.Equal(t, backup, got)
		}
	}
}

func TestWriteAtomicFailsWhenTheBackupFails(t *testing.T) {
	file := filepath.Join(t.TempDir(), "netclient.json")
	require.NoError(t, WriteJSONAtomic(file, replacedConfig, file+".lck", 0700))
	previous, err := os.ReadFile(file)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(file+".bak", "keep"), 0700))
	assert.Error(t, WriteJSONAtomic(file, nextConfig, file+".lck", 0700))
	got, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, string(previous), string(got), "netclient.json keeps the previous version")
	assert.DirExists(t, filepath.Join(file+".bak", "keep"))
	temps, err := filepath.Glob(file + ".*.tmp")
	require.NoError(t, err)
	assert.Empty(t, temps)
}
