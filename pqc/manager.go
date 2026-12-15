package pqc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"time"

	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// SignalPublisher sends MQTT recovery/invalidation metadata (no secrets).
type SignalPublisher func(sig InvalidateSignal) error

// ActivityFunc returns peer activity for rotation scheduling.
type ActivityFunc func(peerPubKey string) PeerActivity

// PeerProvider returns the current actual WireGuard peer set and overlay IPs.
type PeerProvider func() (localWGPK string, peers []ActualPeer, metricsPort int, enabled bool)

// Manager is the process-level PQC controller. It survives internal Netclient
// reinitializations; only process restart creates a new Manager/instance ID.
type Manager struct {
	mu sync.Mutex

	InstanceID string
	Store      *Store
	Replay     *ReplaySeen
	WG         WireGuardController
	Publish    SignalPublisher
	Activity   ActivityFunc
	Peers      PeerProvider

	RotationInterval time.Duration
	RotateIdle       bool
	Workers          int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	started bool
	sem     chan struct{}
}

var (
	globalMu sync.RWMutex
	global   *Manager
)

// GetManager returns the process-level singleton (may be nil before Start).
func GetManager() *Manager {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return global
}

// InitManager creates the process singleton if absent. Safe across internal reinits.
func InitManager(wgCtrl WireGuardController, publish SignalPublisher, peers PeerProvider, activity ActivityFunc) *Manager {
	globalMu.Lock()
	defer globalMu.Unlock()
	if global != nil {
		// Update dependencies without clearing state.
		if wgCtrl != nil {
			global.WG = wgCtrl
		}
		if publish != nil {
			global.Publish = publish
		}
		if peers != nil {
			global.Peers = peers
		}
		if activity != nil {
			global.Activity = activity
		}
		return global
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	m := &Manager{
		InstanceID:       hex.EncodeToString(id),
		Store:            NewStore(),
		Replay:           NewReplaySeen(),
		WG:               wgCtrl,
		Publish:          publish,
		Peers:            peers,
		Activity:         activity,
		RotationInterval: DefaultRotationInterval,
		Workers:          DefaultWorkerCount,
	}
	global = m
	return m
}

// ResetGlobalForTests clears the singleton (tests only).
func ResetGlobalForTests() {
	globalMu.Lock()
	defer globalMu.Unlock()
	if global != nil && global.cancel != nil {
		global.cancel()
	}
	global = nil
}

// Start launches rotation workers. Idempotent for internal reinits.
func (m *Manager) Start(parent context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return
	}
	m.ctx, m.cancel = context.WithCancel(parent)
	if m.Workers <= 0 {
		m.Workers = DefaultWorkerCount
	}
	m.sem = make(chan struct{}, m.Workers)
	m.started = true
	m.wg.Add(1)
	go m.rotationLoop()
	slog.Info("pqc manager started", "instance_id", m.InstanceID, "xwing", XWingDraftRevision)
}

// Stop halts workers but preserves in-memory state (internal reinit).
// Use ShutdownProcess to clear secrets on full process exit.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started {
		return
	}
	m.cancel()
	m.wg.Wait()
	m.started = false
}

// ShutdownProcess clears all secrets (process exit).
func (m *Manager) ShutdownProcess() {
	m.Stop()
	m.Store.ForEach(func(st *PeerPQState) {
		st.ClearSecrets()
	})
}

// MergePeersForConfigure returns peers with InstalledPSK injected.
func (m *Manager) MergePeersForConfigure(localWGPK string, peers []wgtypes.PeerConfig, replacePeers bool) []wgtypes.PeerConfig {
	out := MergeInstalledPSKs(m.Store, localWGPK, peers)
	if replacePeers {
		m.Store.ForEach(func(st *PeerPQState) {
			if st.VerifiedProtected {
				st.VerifiedProtected = false
				st.Activation = PhaseInstalled // still installed, needs re-verify
			}
		})
	}
	return out
}

// OnPeersUpdated schedules establishment for new actual peers and cleans removed ones.
func (m *Manager) OnPeersUpdated() {
	if m.Peers == nil {
		return
	}
	local, peers, _, enabled := m.Peers()
	if !enabled {
		return
	}
	live := make(map[string]ActualPeer, len(peers))
	for _, p := range peers {
		if p.Remove || p.HasExternalPSK {
			continue
		}
		live[p.PublicKey.String()] = p
		key := PeerKey{LocalPublicKey: local, PeerPublicKey: p.PublicKey.String()}
		st := m.Store.GetOrCreate(key)
		st.OverlayIP = ""
		if p.OverlayIP != nil {
			st.OverlayIP = p.OverlayIP.String()
		}
		if st.InstalledPSK == nil && st.Status != StatusNegotiating && st.Status != StatusActivating {
			st.Status = StatusPending
			m.enqueue(func() { m.establishPeer(key) })
		}
	}
	for _, key := range m.Store.SnapshotKeys() {
		if _, ok := live[key.PeerPublicKey]; !ok {
			m.Store.Delete(key)
		}
	}
}

// OnProcessStartInvalidation sends MQTT invalidate to peers when state was lost.
func (m *Manager) OnProcessStartInvalidation(hostID string, peerHostIDs map[string]string) {
	if m.Publish == nil {
		return
	}
	local, peers, _, enabled := m.Peers()
	if !enabled {
		return
	}
	for _, p := range peers {
		if p.Remove {
			continue
		}
		toHost := peerHostIDs[p.PublicKey.String()]
		if toHost == "" {
			continue
		}
		sig := InvalidateSignal{
			Action:         "PQC_INVALIDATE",
			FromHostID:     hostID,
			ToHostID:       toHost,
			FromHostPubKey: local,
			ToHostPubKey:   p.PublicKey.String(),
			InstanceID:     m.InstanceID,
			RecoveryID:     NewRecoveryID(),
			Reason:         ReasonProcessRestart,
			ExpiryUnix:     time.Now().Add(5 * time.Minute).Unix(),
			TimeStamp:      time.Now().Unix(),
		}
		m.enqueue(func() {
			if err := m.Publish(sig); err != nil {
				slog.Debug("pqc invalidate publish failed", "err", err)
			}
		})
	}
}

// HandleInvalidateSignal processes inbound MQTT recovery metadata.
func (m *Manager) HandleInvalidateSignal(sig InvalidateSignal) {
	local, _, _, enabled := m.Peers()
	if !enabled {
		return
	}
	key := PeerKey{LocalPublicKey: local, PeerPublicKey: sig.FromHostPubKey}
	st, _ := m.Store.Get(key)
	ok, why := ShouldAcceptInvalidation(st, sig, m.InstanceID, time.Now())
	if !ok {
		slog.Info("pqc invalidate rejected", "reason", why, "peer", sig.FromHostPubKey)
		return
	}
	if st == nil {
		st = m.Store.GetOrCreate(key)
	}
	ClearForRecovery(st, sig.Reason)
	// Clear WG PSK by resetting peer without PSK then re-establish.
	if m.WG != nil {
		if snap, err := m.WG.SnapshotPeer(key.PeerPublicKey); err == nil {
			_ = m.WG.ResetPeerWithPSK(snap, nil)
		}
	}
	m.enqueue(func() { m.establishPeer(key) })
}

// ReapplyInstalledPSKs after interface recreation.
func (m *Manager) ReapplyInstalledPSKs() {
	if m.WG == nil {
		return
	}
	m.Store.ForEach(func(st *PeerPQState) {
		if st.InstalledPSK == nil {
			return
		}
		if err := m.WG.InstallPSKInPlace(st.Key.PeerPublicKey, st.InstalledPSK); err != nil {
			slog.Warn("pqc reapply psk failed", "peer", st.Key.PeerPublicKey, "err", err)
			return
		}
		st.VerifiedProtected = false
		st.Activation = PhaseInstalled
	})
}

// DisableAndClear coordinates disablement.
func (m *Manager) DisableAndClear(reason string) {
	m.Store.ForEach(func(st *PeerPQState) {
		ClearForRecovery(st, reason)
		if m.WG != nil {
			if snap, err := m.WG.SnapshotPeer(st.Key.PeerPublicKey); err == nil {
				_ = m.WG.ResetPeerWithPSK(snap, nil)
			}
		}
	})
}

func (m *Manager) enqueue(fn func()) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		select {
		case m.sem <- struct{}{}:
			defer func() { <-m.sem }()
		case <-m.ctx.Done():
			return
		}
		fn()
	}()
}

func (m *Manager) rotationLoop() {
	defer m.wg.Done()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
			m.tickRotation()
		}
	}
}

func (m *Manager) tickRotation() {
	local, peers, port, enabled := m.Peers()
	if !enabled || port <= 0 {
		return
	}
	_ = peers
	interval := ClampRotationInterval(m.RotationInterval)
	m.Store.ForEach(func(st *PeerPQState) {
		act := PeerActivity{}
		if m.Activity != nil {
			act = m.Activity(st.Key.PeerPublicKey)
		}
		if !ShouldRotate(st, act, m.RotateIdle) {
			return
		}
		key := st.Key
		m.enqueue(func() { m.rotatePeer(key, local, port) })
	})
	_ = interval
}

func (m *Manager) establishPeer(key PeerKey) {
	st, ok := m.Store.TryBeginOp(key)
	if !ok {
		return
	}
	defer m.Store.EndOp(key)

	local, peers, port, enabled := m.Peers()
	if !enabled {
		st.Status = StatusDisabled
		return
	}
	var peer ActualPeer
	found := false
	for _, p := range peers {
		if p.PublicKey.String() == key.PeerPublicKey {
			peer = p
			found = true
			break
		}
	}
	if !found || peer.OverlayIP == nil {
		st.Status = StatusFailed
		st.FailedStage = "no_overlay"
		return
	}
	if !SelectInitiator(local, key.PeerPublicKey) {
		// Non-initiator: send status want-negotiate; initiator will start.
		st.Status = StatusPending
		_ = m.probeCapabilities(peer.OverlayIP, port, key.PeerPublicKey, local, true)
		return
	}
	st.Status = StatusNegotiating
	if err := m.doExchangeAndActivate(st, peer.OverlayIP, port, local, key.PeerPublicKey, ModeInitialReset, st.ActiveEpoch+1); err != nil {
		slog.Debug("pqc establish failed", "peer", key.PeerPublicKey, "err", err)
		st.Status = StatusFailed
		st.FailedStage = "establish"
		return
	}
	ScheduleAfterSuccess(st, m.RotationInterval)
}

func (m *Manager) rotatePeer(key PeerKey, local string, port int) {
	st, ok := m.Store.TryBeginOp(key)
	if !ok {
		return
	}
	defer m.Store.EndOp(key)
	if ActivationUnresolved(st) || !st.VerifiedProtected {
		return
	}
	_, peers, _, enabled := m.Peers()
	if !enabled {
		return
	}
	var peer ActualPeer
	for _, p := range peers {
		if p.PublicKey.String() == key.PeerPublicKey {
			peer = p
			break
		}
	}
	if peer.OverlayIP == nil {
		return
	}
	if !SelectInitiator(local, key.PeerPublicKey) {
		return
	}
	st.Status = StatusRotating
	if err := m.doExchangeAndActivate(st, peer.OverlayIP, port, local, key.PeerPublicKey, ModeInplaceRotate, st.ActiveEpoch+1); err != nil {
		slog.Debug("pqc rotate failed", "peer", key.PeerPublicKey, "err", err)
		// Retain installed PSK
		st.Status = StatusActive
		st.FailedStage = "rotate"
		st.NextRotation = NextRotationTime(m.RotationInterval, DefaultRotationJitter)
		return
	}
	ScheduleAfterSuccess(st, m.RotationInterval)
}

func (m *Manager) doExchangeAndActivate(st *PeerPQState, overlay net.IP, port int, local, peer string, mode string, epoch uint64) error {
	auth := &TransportAuth{LocalWGPK: local, Peers: mustPeers(m)}
	if err := auth.AuthorizeOutboundDialTarget(peer, overlay); err != nil {
		return err
	}
	conn, err := DialMetrics(overlay, port, peer, local, defaultPQTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()

	caps := EncodeCapabilities(CapabilitiesPayload{
		Version:    ProtocolVersion,
		Suite:      AlgorithmSuite,
		Enabled:    true,
		LocalWGPK:  local,
		InstanceID: m.InstanceID,
	})
	if err := conn.WriteFrame(MsgCapabilities, caps); err != nil {
		return err
	}
	capResp, err := conn.ReadFrame()
	if err != nil {
		return err
	}
	if capResp.Type != MsgCapabilities {
		st.Status = StatusLegacy
		return errLegacy
	}
	remoteCaps, err := DecodeCapabilities(capResp.Payload)
	if err != nil {
		return err
	}
	if !remoteCaps.Enabled || remoteCaps.Suite != AlgorithmSuite {
		st.Status = StatusLegacy
		return errLegacy
	}

	keys, exchangeID, err := RunInitiatorExchange(conn, local, peer, epoch, caps, m.Replay)
	if err != nil {
		return err
	}
	ApplyNegotiatedKeys(st, keys, exchangeID, epoch, mode)
	keys.Zero()

	// Coordinate activation
	if st.ActivateKey == nil {
		return errNoActivateKey
	}
	mac := ActivationMAC(st.ActivateKey[:], exchangeID, epoch, mode)
	if err := conn.WriteFrame(MsgActivatePrepare, EncodeActivation(ActivationPayload{
		ExchangeID: exchangeID, Epoch: epoch, Mode: mode, MAC: mac,
	})); err != nil {
		return err
	}
	ack, err := conn.ReadFrame()
	if err != nil {
		return err
	}
	if ack.Type != MsgActivateAck {
		return errBadActivate
	}
	if err := InstallPending(st, m.WG); err != nil {
		return err
	}
	_ = conn.WriteFrame(MsgActivateCommit, EncodeActivation(ActivationPayload{
		ExchangeID: exchangeID, Epoch: epoch, Mode: mode, MAC: mac,
	}))
	return WaitAndVerify(st, m.WG)
}

func (m *Manager) probeCapabilities(overlay net.IP, port int, peer, local string, wantNegotiate bool) error {
	conn, err := DialMetrics(overlay, port, peer, local, defaultPQTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.WriteFrame(MsgStatus, EncodeStatus(StatusPayload{
		LocalWGPK: local, State: string(StatusPending), InstanceID: m.InstanceID, WantNegotiate: wantNegotiate,
	}))
	return nil
}

// HandleInboundPQ processes a PQ frame sequence on an accepted metrics conn.
func (m *Manager) HandleInboundPQ(raw net.Conn, br interface{ Read([]byte) (int, error) }, first Frame) {
	// Implemented via networking adapter using ReadFrameFrom.
}

var (
	errLegacy        = errorsNew("pqc: legacy peer")
	errNoActivateKey = errorsNew("pqc: missing activate key")
	errBadActivate   = errorsNew("pqc: bad activation ack")
)

func errorsNew(s string) error { return &pqcError{s} }

type pqcError struct{ s string }

func (e *pqcError) Error() string { return e.s }

func mustPeers(m *Manager) []ActualPeer {
	if m.Peers == nil {
		return nil
	}
	_, peers, _, _ := m.Peers()
	return peers
}

// HandleResponderSession runs responder AKE + activation on an existing PQ conn.
func (m *Manager) HandleResponderSession(conn *Conn, first Frame, peer ActualPeer) error {
	local, _, _, enabled := m.Peers()
	if !enabled {
		return errLegacy
	}
	key := PeerKey{LocalPublicKey: local, PeerPublicKey: peer.PublicKey.String()}
	st, ok := m.Store.TryBeginOp(key)
	if !ok {
		return nil
	}
	defer m.Store.EndOp(key)

	caps := EncodeCapabilities(CapabilitiesPayload{
		Version: ProtocolVersion, Suite: AlgorithmSuite, Enabled: true,
		LocalWGPK: local, InstanceID: m.InstanceID,
	})

	frame := first
	if frame.Type == MsgCapabilities {
		_ = conn.WriteFrame(MsgCapabilities, caps)
		var err error
		frame, err = conn.ReadFrame()
		if err != nil {
			return err
		}
	}
	if frame.Type == MsgStatus {
		return nil
	}
	if frame.Type != MsgExchangeInit {
		return nil
	}
	st.Status = StatusNegotiating
	keys, exchangeID, epoch, err := RunResponderExchange(conn, frame, local, peer.PublicKey.String(), caps, m.Replay)
	if err != nil {
		st.Status = StatusFailed
		return err
	}
	mode := ModeInitialReset
	if st.VerifiedProtected || st.InstalledPSK != nil {
		mode = ModeInplaceRotate
	}
	ApplyNegotiatedKeys(st, keys, exchangeID, epoch, mode)
	keys.Zero()

	prep, err := conn.ReadFrame()
	if err != nil {
		return err
	}
	if prep.Type != MsgActivatePrepare {
		return errBadActivate
	}
	act, err := DecodeActivation(prep.Payload)
	if err != nil {
		return err
	}
	if st.ActivateKey == nil || !EqualMAC(act.MAC, ActivationMAC(st.ActivateKey[:], act.ExchangeID, act.Epoch, act.Mode)) {
		return errBadActivate
	}
	mode = act.Mode
	st.ActivationMode = mode
	_ = conn.WriteFrame(MsgActivateAck, EncodeActivation(act))
	if err := InstallPending(st, m.WG); err != nil {
		return err
	}
	// Wait for commit (best effort)
	_, _ = conn.ReadFrame()
	if err := WaitAndVerify(st, m.WG); err != nil {
		return err
	}
	ScheduleAfterSuccess(st, m.RotationInterval)
	return nil
}

// DiagSnapshot returns non-secret diagnostics.
func (m *Manager) DiagSnapshot() []PeerDiag {
	var out []PeerDiag
	now := time.Now()
	m.Store.ForEach(func(st *PeerPQState) {
		d := PeerDiag{
			PeerPublicKey:      st.Key.PeerPublicKey,
			Status:             string(st.Status),
			VerifiedProtection: st.VerifiedProtected,
			ActivationPhase:    string(st.Activation),
			ProtocolVersion:    st.ProtocolVersion,
			AlgorithmSuite:     st.AlgorithmSuite,
			ActiveEpoch:        st.ActiveEpoch,
			PendingEpoch:       st.PendingEpoch,
			FailedStage:        st.FailedStage,
			RecoveryReason:     st.RecoveryReason,
		}
		if !st.InstalledAt.IsZero() {
			d.InstalledPSKAgeSec = int64(now.Sub(st.InstalledAt).Seconds())
		}
		if !st.PendingSince.IsZero() {
			d.PendingDurationSec = int64(now.Sub(st.PendingSince).Seconds())
		}
		if !st.LastRotation.IsZero() {
			d.LastRotationUnix = st.LastRotation.Unix()
		}
		if !st.NextRotation.IsZero() {
			d.NextRotationUnix = st.NextRotation.Unix()
		}
		out = append(out, d)
	})
	return out
}
