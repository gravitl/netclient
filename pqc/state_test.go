package pqc

import "testing"

func TestPromotePendingKeepsPreviousPSK(t *testing.T) {
	var oldPSK, newPSK [32]byte
	oldPSK[0] = 1
	newPSK[0] = 2

	st := &PeerPQState{
		InstalledPSK: clone32(newPSK[:]),
		PendingPSK:   clone32(newPSK[:]),
		PreviousPSK:  clone32(oldPSK[:]),
		PendingEpoch: 7,
	}
	st.PromotePending()

	if st.PreviousPSK == nil || st.PreviousPSK[0] != 1 {
		t.Fatal("promotion must keep the previously installed PSK for rollback")
	}
	if st.InstalledPSK == nil || st.InstalledPSK[0] != 2 {
		t.Fatal("installed PSK should remain the newly installed key")
	}
	if st.PendingPSK != nil {
		t.Fatal("pending PSK should be cleared after promotion")
	}
	if st.ActiveEpoch != 7 || !st.VerifiedProtected {
		t.Fatal("promotion should verify the pending epoch")
	}
}
