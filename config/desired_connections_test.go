package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDesiredConnectionsRequireLock(t *testing.T) {
	dir := t.TempDir()
	SetDesiredConnectionsDirForTest(dir)
	t.Cleanup(func() { SetDesiredConnectionsDirForTest("") })
	require.NoError(t, os.Mkdir(filepath.Join(dir, desiredConnectionsLockfile), 0700))
	require.Error(t, RememberDesiredNetwork("alice", "tenant", "network"))
	require.NoFileExists(t, desiredConnectionsPath())
}

func TestWriteJSONAtomicRequiresLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nodes.json")
	require.Error(t, WriteJSONAtomic(path, NodeMap{}, filepath.Join(dir, "missing", NodeLockfile), 0600))
	require.NoFileExists(t, path)
}

func TestDesiredNetworksRememberForgetAndIsolation(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, RememberDesiredNetwork("alice", "t1", "net1"))
	require.NoError(t, RememberDesiredNetwork("alice", "t1", "net2"))
	require.NoError(t, RememberDesiredNetwork("alice", "t1", "net1")) // most recent
	assert.Equal(t, []string{"net2", "net1"}, GetDesiredNetworks("alice", "t1"))

	require.NoError(t, ForgetDesiredNetwork("alice", "t1", "net2"))
	assert.Equal(t, []string{"net1"}, GetDesiredNetworks("alice", "t1"))
	assert.Empty(t, GetDesiredNetworks("bob", "t1"))
	assert.Empty(t, GetDesiredNetworks("alice", "t2"))

	require.NoError(t, SetDesiredNetworks("alice", "t1", []string{"net3", "net3", " net4 "}))
	assert.Equal(t, []string{"net3", "net4"}, GetDesiredNetworks("alice", "t1"))

	require.FileExists(t, filepath.Join(desiredConnectionsDir, desiredConnectionsFile))
}

func TestClearAllDesiredConnections(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, SnapshotDesiredState("alice", "t1", []string{"netmaker-1"}, true, false, "eg-1", "netmaker-1"))
	require.NoError(t, RememberDesiredNetwork("bob", "", "other-net"))
	assert.Equal(t, []string{"netmaker-1"}, GetDesiredNetworks("alice", "t1"))
	assert.Equal(t, []string{"other-net"}, GetDesiredNetworks("bob", ""))

	require.NoError(t, ClearAllDesiredConnections())
	assert.Empty(t, GetDesiredNetworks("alice", "t1"))
	assert.False(t, GetDesiredWantIGW("alice", "t1"))
	assert.Empty(t, GetDesiredEgressID("alice", "t1"))
	assert.Empty(t, GetDesiredNetworks("bob", ""))
}

func TestClearUserDesiredConnections(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, RememberDesiredNetwork("alice", "t1", "net1"))
	require.NoError(t, RememberDesiredNetwork("alice", "t2", "net2"))
	require.NoError(t, RememberDesiredNetwork("bob", "", "net3"))

	require.NoError(t, ClearUserDesiredConnections("alice"))
	assert.Empty(t, GetDesiredNetworks("alice", "t1"))
	assert.Empty(t, GetDesiredNetworks("alice", "t2"))
	assert.Equal(t, []string{"net3"}, GetDesiredNetworks("bob", ""))
}

func TestClearDesiredState(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, SnapshotDesiredState("alice", "t1", []string{"net1"}, true, true, "eg-1", "net1"))
	require.NoError(t, RememberDesiredNetwork("alice", "t2", "net2"))

	require.NoError(t, ClearDesiredState("alice", "t1"))
	assert.Empty(t, GetDesiredNetworks("alice", "t1"))
	assert.False(t, GetDesiredWantIGW("alice", "t1"))
	assert.Empty(t, GetDesiredEgressID("alice", "t1"))
	assert.Equal(t, []string{"net2"}, GetDesiredNetworks("alice", "t2"))
}

func TestSnapshotDesiredStateRecordsWantIGW(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, SnapshotDesiredState("alice", "t1", []string{"net1"}, true, false, "eg-1", "net1"))
	assert.Equal(t, []string{"net1"}, GetDesiredNetworks("alice", "t1"))
	assert.True(t, GetDesiredWantIGW("alice", "t1"))
	assert.False(t, GetDesiredAutoExit("alice", "t1"))
	assert.Equal(t, "eg-1", GetDesiredEgressID("alice", "t1"))
	assert.Equal(t, "net1", GetDesiredExitNetwork("alice", "t1"))

	require.NoError(t, SetDesiredNetworks("alice", "t1", []string{"net1", "net2"}))
	assert.True(t, GetDesiredWantIGW("alice", "t1"), "updating networks must keep want_igw")
	assert.Equal(t, "eg-1", GetDesiredEgressID("alice", "t1"), "updating networks must keep egress")

	require.NoError(t, SetDesiredWantIGW("alice", "t1", false))
	assert.False(t, GetDesiredWantIGW("alice", "t1"))
	assert.False(t, GetDesiredAutoExit("alice", "t1"))
	assert.Empty(t, GetDesiredEgressID("alice", "t1"))
	assert.Empty(t, GetDesiredExitNetwork("alice", "t1"))
}

func TestSetDesiredAutoExitNode(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, SetDesiredAutoExitNode("alice", "t1", "net1", "eg-near"))
	assert.True(t, GetDesiredWantIGW("alice", "t1"))
	assert.True(t, GetDesiredAutoExit("alice", "t1"))
	assert.Equal(t, "eg-near", GetDesiredEgressID("alice", "t1"))
	assert.Equal(t, "net1", GetDesiredExitNetwork("alice", "t1"))

	require.NoError(t, SetDesiredExitNode("alice", "t1", "net1", "eg-manual"))
	assert.True(t, GetDesiredWantIGW("alice", "t1"))
	assert.False(t, GetDesiredAutoExit("alice", "t1"), "manual select clears auto_exit")
	assert.Equal(t, "eg-manual", GetDesiredEgressID("alice", "t1"))

	require.NoError(t, SnapshotDesiredState("alice", "t1", []string{"net1"}, true, true, "eg-auto", "net1"))
	assert.True(t, GetDesiredAutoExit("alice", "t1"))

	require.NoError(t, ClearDesiredExitNode("alice", "t1"))
	assert.False(t, GetDesiredAutoExit("alice", "t1"))
	assert.False(t, GetDesiredWantIGW("alice", "t1"))
}

func TestSetDesiredNetworksEmptyPreservesFileForOtherUsers(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, SetDesiredNetworks("alice", "t1", []string{"net1"}))
	require.NoError(t, SetDesiredNetworks("bob", "t1", []string{"net2"}))
	require.NoError(t, SetDesiredNetworks("alice", "t1", nil))
	assert.Empty(t, GetDesiredNetworks("alice", "t1"))
	assert.Equal(t, []string{"net2"}, GetDesiredNetworks("bob", "t1"))
}

func TestSkipWriteWithoutUsername(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, SnapshotDesiredState("alice", "t1", []string{"netmaker"}, false, false, "", ""))
	require.NoError(t, RememberDesiredNetwork("", "t1", "cli-net"))
	require.NoError(t, SetDesiredWantIGW("", "", true))
	require.NoError(t, SnapshotDesiredState("", "", []string{"cli-net"}, true, false, "eg", "cli-net"))

	assert.Equal(t, []string{"netmaker"}, GetDesiredNetworks("alice", "t1"))
	assert.False(t, GetDesiredWantIGW("alice", "t1"))
	assert.Empty(t, GetDesiredNetworks("", ""))
	_, err := os.Stat(filepath.Join(desiredConnectionsDir, desiredConnectionsFile))
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(desiredConnectionsDir, desiredConnectionsFile))
	require.NoError(t, err)
	assert.NotContains(t, string(data), `"cli-net"`)
}

func TestEmptyTenantDesiredState(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, RememberDesiredNetwork("alice", "", "net1"))
	require.NoError(t, SetDesiredWantIGW("alice", "", true))
	assert.Equal(t, []string{"net1"}, GetDesiredNetworks("alice", ""))
	assert.True(t, GetDesiredWantIGW("alice", ""))
	assert.Empty(t, GetDesiredNetworks("alice", "t1"), "empty tenant must not collide with MSP tenant")

	require.NoError(t, SnapshotDesiredState("alice", "", []string{"net2"}, false, false, "", ""))
	assert.Equal(t, []string{"net2"}, GetDesiredNetworks("alice", ""))
	assert.False(t, GetDesiredWantIGW("alice", ""))
}

func TestCLIDoesNotCreateDesiredConnectionsFile(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, RememberDesiredNetwork("", "", "net1"))
	require.NoError(t, SetDesiredWantIGW("", "t1", true))
	_, err := os.Stat(filepath.Join(desiredConnectionsDir, desiredConnectionsFile))
	assert.True(t, os.IsNotExist(err))
}

func TestWritesNestedUserTenantShape(t *testing.T) {
	desiredConnectionsDir = t.TempDir()
	t.Cleanup(func() { desiredConnectionsDir = "" })

	require.NoError(t, SnapshotDesiredState("alice", "t1", []string{"net1"}, true, true, "eg-1", "net1"))

	data, err := os.ReadFile(filepath.Join(desiredConnectionsDir, desiredConnectionsFile))
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"alice": {
			"t1": {
				"networks": ["net1"],
				"want_igw": true,
				"auto_exit": true,
				"egress_id": "eg-1",
				"exit_network": "net1"
			}
		}
	}`, string(data))
}
