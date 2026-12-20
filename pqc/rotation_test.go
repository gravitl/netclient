package pqc

import (
	"testing"
	"time"
)

func TestNeedsReverifyInstalledUnverified(t *testing.T) {
	var psk [32]byte
	psk[0] = 1
	st := &PeerPQState{
		InstalledPSK:      clone32(psk[:]),
		VerifiedProtected: false,
	}
	if !NeedsReverify(st) {
		t.Fatal("installed unverified peer should be retried")
	}
	st.NextRotation = time.Now().Add(time.Minute)
	if NeedsReverify(st) {
		t.Fatal("retry should wait for backoff")
	}
}
