package pqc

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeWG struct {
	resetErr error
	cleared  int
	removed  int
	resetPSK []*[32]byte
}

func (f *fakeWG) SnapshotPeer(peerPubKey string) (wgtypes.PeerConfig, error) {
	pk, err := wgtypes.ParseKey(peerPubKey)
	if err != nil {
		return wgtypes.PeerConfig{}, err
	}
	return wgtypes.PeerConfig{PublicKey: pk}, nil
}
func (f *fakeWG) InstallPSKInPlace(string, *[32]byte) error { return nil }
func (f *fakeWG) ResetPeerWithPSK(_ wgtypes.PeerConfig, psk *[32]byte) error {
	if f.resetErr != nil {
		return f.resetErr
	}
	f.cleared++
	f.resetPSK = append(f.resetPSK, psk)
	return nil
}
func (f *fakeWG) ConfigurePeerWithPSK(string, *[32]byte) error { return nil }
func (f *fakeWG) RemovePeer(string) error                      { f.removed++; return nil }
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

func TestDiscardPeerPQDefersWhileOpInFlight(t *testing.T) {
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: NewStore(), WG: &fakeWG{}}
	key := PeerKey{LocalPublicKey: local.PublicKey().String(), PeerPublicKey: peer.PublicKey().String()}
	st := m.Store.GetOrCreate(key)
	var psk [32]byte
	psk[0] = 3
	st.InstalledPSK = clone32(psk[:])
	if _, ok := m.Store.TryBeginOp(key); !ok {
		t.Fatal("expected to begin op")
	}

	m.discardPeerPQ(key, ReasonDisablePQC)

	got, ok := m.Store.Get(key)
	if !ok || got == nil {
		t.Fatal("in-flight discard must keep peer state")
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	if !got.InFlight {
		t.Fatal("expected op to remain in flight")
	}
	if !got.PendingRecovery {
		t.Fatal("expected pending recovery")
	}
	if got.InstalledPSK == nil {
		t.Fatal("expected installed PSK to remain until the in-flight op ends")
	}
}

func TestClearDevicePSKReaddsClassicalWhenRemotePQCOff(t *testing.T) {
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
		Peers: func() (string, []ActualPeer, int, bool) {
			return local.PublicKey().String(), []ActualPeer{{
				PublicKey: peer.PublicKey(),
				EnablePQC: false,
			}}, 51821, true
		},
	}
	if err := m.clearDevicePSK(peer.PublicKey().String()); err != nil {
		t.Fatal(err)
	}
	if wg.removed != 0 {
		t.Fatalf("removed = %d, want classical re-add", wg.removed)
	}
	if wg.cleared != 1 || len(wg.resetPSK) != 1 || wg.resetPSK[0] != nil {
		t.Fatal("expected ResetPeerWithPSK with a nil PSK")
	}
}

func TestClearDevicePSKRemovesPeerWhenBothSidesPQC(t *testing.T) {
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
		Peers: func() (string, []ActualPeer, int, bool) {
			return local.PublicKey().String(), []ActualPeer{{
				PublicKey: peer.PublicKey(),
				EnablePQC: true,
			}}, 51821, true
		},
	}
	if err := m.clearDevicePSK(peer.PublicKey().String()); err != nil {
		t.Fatal(err)
	}
	if wg.removed != 1 {
		t.Fatalf("removed = %d", wg.removed)
	}
	if wg.cleared != 0 {
		t.Fatalf("cleared = %d", wg.cleared)
	}
}

func TestHandleInvalidateDefersWhileOpInFlight(t *testing.T) {
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	localPub := local.PublicKey().String()
	peerPub := peer.PublicKey().String()
	m := &Manager{
		Store:      NewStore(),
		WG:         &fakeWG{},
		InstanceID: "local-instance",
		Peers: func() (string, []ActualPeer, int, bool) {
			return localPub, []ActualPeer{{PublicKey: peer.PublicKey(), EnablePQC: true}}, 51821, true
		},
	}
	key := PeerKey{LocalPublicKey: localPub, PeerPublicKey: peerPub}
	st := m.Store.GetOrCreate(key)
	var psk [32]byte
	psk[0] = 4
	st.InstalledPSK = clone32(psk[:])
	if _, ok := m.Store.TryBeginOp(key); !ok {
		t.Fatal("expected to begin op")
	}

	m.HandleInvalidateSignal(InvalidateSignal{
		RecoveryID:     "rid",
		FromHostPubKey: peerPub,
		ToHostPubKey:   localPub,
		InstanceID:     "remote-instance",
		Reason:         ReasonProcessRestart,
		ExpiryUnix:     time.Now().Add(time.Minute).Unix(),
		TimeStamp:      time.Now().Unix(),
	})

	got, ok := m.Store.Get(key)
	if !ok || got == nil {
		t.Fatal("expected peer state to remain")
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	if got.InstalledPSK == nil {
		t.Fatal("invalidate must not wipe secrets while an op is in flight")
	}
	if !got.PendingRecovery {
		t.Fatal("expected pending recovery")
	}
}

func TestOpenSignalPipeRefusesLiveSession(t *testing.T) {
	m := &Manager{
		PublishFrame: func(string, Frame) error { return nil },
		signalPipes:  make(map[string]*SignalPipe),
	}
	first, err := m.openSignalPipe("peer")
	if err != nil {
		t.Fatal(err)
	}
	defer m.closeSignalPipe("peer", first)
	if _, err := m.openSignalPipe("peer"); err == nil {
		t.Fatal("expected live signal session to be preserved")
	}
	first.Deliver(Frame{Type: MsgCapabilities, Payload: []byte("keep")})
	got, err := first.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Payload) != "keep" {
		t.Fatalf("live pipe dropped frame: %q", got.Payload)
	}
}

func TestEnqueueIgnoredAfterStop(t *testing.T) {
	m := &Manager{Store: NewStore()}
	m.Start(context.Background())
	m.Stop()
	done := make(chan struct{})
	m.enqueue(func() { close(done) })
	select {
	case <-done:
		t.Fatal("enqueue ran after Stop")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestResetForDaemonRestartClearsSecretsWithoutDeadlock(t *testing.T) {
	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: NewStore(), InstanceID: "old-instance"}
	key := PeerKey{LocalPublicKey: local.PublicKey().String(), PeerPublicKey: peer.PublicKey().String()}
	st := m.Store.GetOrCreate(key)
	var psk [32]byte
	psk[0] = 5
	st.InstalledPSK = clone32(psk[:])
	st.VerifiedProtected = true
	st.Status = StatusActive
	st.Activation = PhaseVerified

	done := make(chan struct{})
	go func() {
		m.ResetForDaemonRestart()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ResetForDaemonRestart deadlocked")
	}

	got, ok := m.Store.Get(key)
	if !ok || got == nil {
		t.Fatal("expected peer state to remain")
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	if got.InstalledPSK != nil || got.VerifiedProtected {
		t.Fatal("expected secrets to be cleared")
	}
	if got.Status != StatusPending {
		t.Fatalf("status = %s", got.Status)
	}
	if m.InstanceID == "old-instance" {
		t.Fatal("expected a new instance id")
	}
}
