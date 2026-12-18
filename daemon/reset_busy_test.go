package daemon

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWaitInProcessResetIdle(t *testing.T) {
	// Ensure clean slate if other tests left a count (should not).
	for InProcessResetBusy() {
		EndInProcessReset()
	}
	require.False(t, InProcessResetBusy())
	require.NoError(t, WaitInProcessResetIdle(time.Second))

	BeginInProcessReset()
	assert.True(t, InProcessResetBusy())
	assert.Error(t, WaitInProcessResetIdle(80*time.Millisecond))

	done := make(chan struct{})
	go func() {
		time.Sleep(30 * time.Millisecond)
		EndInProcessReset()
		close(done)
	}()
	require.NoError(t, WaitInProcessResetIdle(time.Second))
	<-done
	assert.False(t, InProcessResetBusy())
}

func TestEndInProcessResetUnmatchedDoesNotWipeBegin(t *testing.T) {
	for InProcessResetBusy() {
		EndInProcessReset()
	}
	require.False(t, InProcessResetBusy())

	// Extra Ends must not clear a later Begin (old Store(0) clamp could).
	EndInProcessReset()
	EndInProcessReset()
	BeginInProcessReset()
	assert.True(t, InProcessResetBusy())
	assert.Equal(t, int32(1), resetBusy.Load())

	EndInProcessReset()
	assert.False(t, InProcessResetBusy())
	EndInProcessReset() // unmatched after zero
	assert.False(t, InProcessResetBusy())
	assert.Equal(t, int32(0), resetBusy.Load())
}

func TestRequestInProcessResetMarksBusyUntilDone(t *testing.T) {
	for InProcessResetBusy() {
		EndInProcessReset()
	}
	released := make(chan struct{})
	SetInProcessReset(func(done chan struct{}) {
		go func() {
			<-released
			close(done)
		}()
	})
	t.Cleanup(func() { SetInProcessReset(nil) })

	out := RequestInProcessReset()
	require.NotNil(t, out)
	assert.True(t, InProcessResetBusy(), "busy from enqueue")
	close(released)
	select {
	case <-out:
	case <-time.After(time.Second):
		t.Fatal("RequestInProcessReset did not finish")
	}
	assert.False(t, InProcessResetBusy())
}
