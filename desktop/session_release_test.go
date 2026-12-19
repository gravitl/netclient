package desktop

import (
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/functions"
	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFilterPreservedClearsAfterEndSessionRelease(t *testing.T) {
	dir := t.TempDir()
	config.SetDesiredConnectionsDirForTest(dir)
	t.Cleanup(func() {
		config.SetDesiredConnectionsDirForTest("")
		sessionReleased.Store(false)
	})

	require.NoError(t, config.RememberDesiredNetwork("alice", "t1", "netmaker"))
	keep := map[string]struct{}{"netmaker": {}}

	beginSessionRelease()
	assert.Nil(t, filterPreservedConnections(keep),
		"logout latch must strip preserved connections")

	EndSessionRelease()
	// No active UI session → filter returns the snapshot unchanged (headless /
	// test). What matters is the latch no longer forces nil.
	filtered := filterPreservedConnections(keep)
	assert.Equal(t, keep, filtered)
}

func TestPreserveConnectionsSkippedWhileSessionReleased(t *testing.T) {
	t.Cleanup(func() {
		sessionReleased.Store(false)
		functions.GUI.SuppressNodeSync = nil
		config.DeleteNodes()
	})
	functions.GUI.SuppressNodeSync = func() bool { return sessionReleased.Load() }

	config.SetNodes([]models.Node{{
		CommonNode: models.CommonNode{Network: "netmaker", Connected: true},
	}})
	beginSessionRelease()
	functions.PreserveConnectionsAfterSync([]models.Node{{
		CommonNode: models.CommonNode{Network: "yes", Connected: true},
	}})
	_, hasGhost := config.GetNodes()["yes"]
	assert.False(t, hasGhost, "old-tenant peer map must not replace nodes during release")
	_, hasNetmaker := config.GetNodes()["netmaker"]
	assert.True(t, hasNetmaker, "local map unchanged while suppressed")

	EndSessionRelease()
	functions.PreserveConnectionsAfterSync([]models.Node{{
		CommonNode: models.CommonNode{Network: "netmaker", Connected: false},
	}})
	_, hasNetmaker = config.GetNodes()["netmaker"]
	assert.True(t, hasNetmaker)
}
