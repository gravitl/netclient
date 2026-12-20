package pqc

import (
	"errors"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeWG struct {
	resetErr error
	cleared  int
}

func (f *fakeWG) SnapshotPeer(peerPubKey string) (wgtypes.PeerConfig, error) {
	pk, err := wgtypes.ParseKey(peerPubKey)
	if err != nil {
		return wgtypes.PeerConfig{}, err
	}
	return wgtypes.PeerConfig{PublicKey: pk}, nil
}
func (f *fakeWG) InstallPSKInPlace(string, *[32]byte) error { return nil }
func (f *fakeWG) ResetPeerWithPSK(wgtypes.PeerConfig, *[32]byte) error {
	if f.resetErr != nil {
		return f.resetErr
	}
	f.cleared++
	return nil
}
func (f *fakeWG) ConfigurePeerWithPSK(string, *[32]byte) error { return nil }
func (f *fakeWG) RemovePeer(string) error                      { f.cleared++; return nil }
func (f *fakeWG) HandshakeTime(string) (time.Time, error)      { return time.Now(), nil }
func (f *fakeWG) ReceiveBytes(string) (int64, error)           { return 0, nil }

func TestDiscardPeerPQKeepsStateWhenClearFails(t *testing.T) {
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{
		Store: NewStore(),
		WG:    &fakeWG{resetErr: errors.New("device busy")},
	}
	key := PeerKey{LocalPublicKey: local.PublicKey().String(), PeerPublicKey: peer.PublicKey().String()}
	st := m.Store.GetOrCreate(key)
	var psk [32]byte
	psk[0] = 7
	st.InstalledPSK = clone32(psk[:])
	st.VerifiedProtected = true

	m.discardPeerPQ(key, ReasonDisablePQC)

	got, ok := m.Store.Get(key)
	if !ok || got == nil {
		t.Fatal("expected PQ state to be kept after PSK clear failure")
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	if got.InstalledPSK == nil {
		t.Fatal("expected installed PSK to remain after clear failure")
	}
	if got.FailedStage != "psk_clear" {
		t.Fatalf("failed stage = %s", got.FailedStage)
	}
}

func TestDiscardPeerPQDeletesStateWhenClearSucceeds(t *testing.T) {
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	wg := &fakeWG{}
	m := &Manager{
		Store: NewStore(),
		WG:    wg,
	}
	key := PeerKey{LocalPublicKey: local.PublicKey().String(), PeerPublicKey: peer.PublicKey().String()}
	st := m.Store.GetOrCreate(key)
	var psk [32]byte
	psk[0] = 9
	st.InstalledPSK = clone32(psk[:])

	m.discardPeerPQ(key, ReasonDisablePQC)

	if _, ok := m.Store.Get(key); ok {
		t.Fatal("expected PQ state to be deleted after successful PSK clear")
	}
	if wg.cleared != 1 {
		t.Fatalf("cleared = %d", wg.cleared)
	}
}

func TestHoldPeersWithoutPSKOmitsUninstalledPeerOnReplace(t *testing.T) {
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{
		Store: NewStore(),
		Peers: func() (string, []ActualPeer, int, bool) {
			return local.PublicKey().String(), []ActualPeer{{
				PublicKey: peer.PublicKey(),
				EnablePQC: true,
			}}, 51821, true
		},
	}
	out := m.HoldPeersWithoutPSK(local.PublicKey().String(), []wgtypes.PeerConfig{{
		PublicKey: peer.PublicKey(),
	}}, true, nil)
	if len(out) != 0 {
		t.Fatalf("expected PQC peer to be held, got %d peers", len(out))
	}
}

func TestMergePeersForConfigureClearsVerifiedForReverify(t *testing.T) {
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: NewStore()}
	key := PeerKey{LocalPublicKey: local.PublicKey().String(), PeerPublicKey: peer.PublicKey().String()}
	st := m.Store.GetOrCreate(key)
	var psk [32]byte
	psk[0] = 1
	st.InstalledPSK = clone32(psk[:])
	st.VerifiedProtected = true
	st.Activation = PhaseVerified

	_ = m.MergePeersForConfigure(local.PublicKey().String(), []wgtypes.PeerConfig{{
		PublicKey: peer.PublicKey(),
	}}, true)

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.VerifiedProtected {
		t.Fatal("replace should clear verified protection until re-verify")
	}
	if st.Activation != PhaseInstalled {
		t.Fatalf("activation = %s", st.Activation)
	}
}
