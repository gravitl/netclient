package desktop

import (
	"testing"

	"github.com/gravitl/netclient/config"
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
