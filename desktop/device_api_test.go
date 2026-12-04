package desktop

import (
	"testing"

	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
)

func TestHideClearedExitSelection(t *testing.T) {
	t.Cleanup(func() { forgetExitClearedLocally("net") })
	markExitClearedLocally("net")

	nodes := []models.DeviceExitNode{
		{EgressID: "e1", Selected: true},
		{EgressID: "e2", Selected: false},
	}
	out, skip := hideClearedExitSelection("net", nodes)
	assert.True(t, skip)
	assert.False(t, out[0].Selected)

	nodes = []models.DeviceExitNode{
		{EgressID: "e1", Selected: false},
	}
	out, skip = hideClearedExitSelection("net", nodes)
	assert.False(t, skip)
	assert.False(t, exitClearedLocally("net"))
	_ = out
}