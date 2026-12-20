package pqc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// SignalPublisher sends MQTT recovery/invalidation metadata (no secrets).
type SignalPublisher func(sig InvalidateSignal) error

// FramePublisher sends one WG-wrapped PQ frame to a peer over the broker.
type FramePublisher func(peerPubKey string, frame Frame) error

// ActivityFunc returns peer activity for rotation scheduling.
type ActivityFunc func(peerPubKey string) PeerActivity

// PeerProvider returns the current actual WireGuard peer set and overlay IPs.
type PeerProvider func() (localWGPK string, peers []ActualPeer, metricsPort int, enabled bool)

// Manager is the process-level PQC controller. It survives internal Netclient
// reinitializations; only process restart creates a new Manager/instance ID.
type Manager struct {
	mu sync.Mutex

	InstanceID   string
	Store        *Store
	Replay       *ReplaySeen
	WG           WireGuardController
	Publish      SignalPublisher
	PublishFrame FramePublisher
	Activity     ActivityFunc
	Peers        PeerProvider

	signalMu    sync.Mutex
	signalPipes map[string]*SignalPipe

	RotationInterval time.Duration
	RotateIdle       bool
	Workers          int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	started  bool
	sem      chan struct{}
	disabled atomic.Bool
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
		if global.signalPipes == nil {
			global.signalPipes = make(map[string]*SignalPipe)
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
		signalPipes:      make(map[string]*SignalPipe),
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
	m.disabled.Store(false)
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
				st.HandshakeAfter = time.Now()
				st.NextRotation = time.Time{}
			}
		})
	}
	return out
}

// HoldPeersWithoutPSK omits or removes PQC peers that do not yet have an installed PSK.
// Stored HostPeers are left unchanged; this only affects the WireGuard apply copy.
func (m *Manager) HoldPeersWithoutPSK(localWGPK string, peers []wgtypes.PeerConfig, replace bool, live map[string]wgtypes.Peer) []wgtypes.PeerConfig {
	if m == nil {
		return peers
	}
	_, actual, _, enabled := m.Peers()
	if !enabled {
		return peers
	}
	pqcPeers := make(map[string]ActualPeer, len(actual))
	for _, p := range actual {
		if p.EnablePQC && !p.HasExternalPSK && !p.Remove {
			pqcPeers[p.PublicKey.String()] = p
		}
	}
	out := make([]wgtypes.PeerConfig, 0, len(peers))
	for _, peer := range peers {
		pub := peer.PublicKey.String()
		if peer.Remove {
			out = append(out, peer)
			continue
		}
		if _, ok := pqcPeers[pub]; !ok {
			out = append(out, peer)
			continue
		}
		if m.Store.InstalledPSKFor(pub, localWGPK) != nil {
			out = append(out, peer)
			continue
		}
		if !replace {
			if _, onDevice := live[pub]; onDevice {
				removed := peer
				removed.Remove = true
				out = append(out, removed)
			}
		}
	}
	return out
}

// ResetForDaemonRestart clears in-memory PQC secrets after an in-process daemon reset.
func (m *Manager) ResetForDaemonRestart() {
	if m == nil {
		return
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	m.InstanceID = hex.EncodeToString(id)
	m.signalMu.Lock()
	for peer, pipe := range m.signalPipes {
		pipe.Close()
		delete(m.signalPipes, peer)
	}
	m.signalMu.Unlock()
	m.Store.ForEach(func(st *PeerPQState) {
		st.mu.Lock()
		st.ClearSecrets()
		st.Status = StatusPending
		st.VerifiedProtected = false
		st.Activation = PhaseNone
		st.mu.Unlock()
	})
}

// HasInstalledPSK reports whether a dynamic PQC PSK is currently installed.
func (m *Manager) HasInstalledPSK(peerPubKey string) bool {
	if m == nil || m.Peers == nil {
		return false
	}
	local, _, _, enabled := m.Peers()
	if !enabled {
		return false
	}
	return m.Store.InstalledPSKFor(peerPubKey, local) != nil
}

// OnPeersUpdated schedules establishment for new actual peers and cleans removed ones.
func (m *Manager) OnPeersUpdated() {
	if m.Peers == nil {
		fmt.Printf("[pqc] OnPeersUpdated: no peer provider\n")
		slog.Info("[pqc] OnPeersUpdated: no peer provider")
		return
	}
	local, peers, port, enabled := m.Peers()
	if !enabled {
		fmt.Printf("[pqc] OnPeersUpdated: disabled (enable_pqc=false)\n")
		slog.Info("[pqc] OnPeersUpdated: disabled")
		return
	}
	m.disabled.Store(false)
	fmt.Printf("[pqc] OnPeersUpdated local=%s peers=%d metrics_port=%d\n", shortKey(local), len(peers), port)
	slog.Info("[pqc] OnPeersUpdated",
		"local", shortKey(local),
		"peers", len(peers),
		"metrics_port", port)
	live := make(map[string]ActualPeer, len(peers))
	scheduled := 0
	for _, p := range peers {
		if p.Remove {
			slog.Info("[pqc] skip removed peer", "peer", shortKey(p.PublicKey.String()))
			continue
		}
		if p.HasExternalPSK {
			slog.Info("[pqc] skip peer with external PSK", "peer", shortKey(p.PublicKey.String()))
			continue
		}
		if !p.EnablePQC {
			fmt.Printf("[pqc] skip peer without enable_pqc peer=%s overlay=%v\n",
				shortKey(p.PublicKey.String()), p.OverlayIP)
			continue
		}
		live[p.PublicKey.String()] = p
		key := PeerKey{LocalPublicKey: local, PeerPublicKey: p.PublicKey.String()}
		st := m.Store.GetOrCreate(key)
		st.mu.Lock()
		st.OverlayIP = ""
		if p.OverlayIP != nil {
			st.OverlayIP = p.OverlayIP.String()
		} else {
			slog.Info("[pqc] peer has no /32 overlay IP — cannot dial metrics TCP",
				"peer", shortKey(p.PublicKey.String()),
				"allowed_ips", len(p.AllowedIPs))
		}
		overlay := st.OverlayIP
		status := st.Status
		verified := st.VerifiedProtected
		hasPSK := st.InstalledPSK != nil
		inFlight := st.InFlight
		st.mu.Unlock()
		if hasPSK && verified {
			fmt.Printf("[pqc] peer %s already has PSK status=%s verified=%v\n",
				shortKey(p.PublicKey.String()), status, verified)
			continue
		}
		if hasPSK && !verified {
			if inFlight || status == StatusNegotiating || status == StatusActivating {
				fmt.Printf("[pqc] peer %s already in flight status=%s\n", shortKey(p.PublicKey.String()), status)
				continue
			}
			fmt.Printf("[pqc] peer %s installed but unverified; scheduling re-verify\n",
				shortKey(p.PublicKey.String()))
			scheduled++
			m.enqueue(func() { m.reverifyOrEstablish(key) })
			continue
		}
		if inFlight || status == StatusNegotiating || status == StatusActivating {
			fmt.Printf("[pqc] peer %s already in flight status=%s\n", shortKey(p.PublicKey.String()), status)
			continue
		}
		st.mu.Lock()
		st.Status = StatusPending
		st.mu.Unlock()
		scheduled++
		init := SelectInitiator(local, key.PeerPublicKey)
		fmt.Printf("[pqc] scheduling establish peer=%s overlay=%s initiator=%v\n",
			shortKey(p.PublicKey.String()), overlay, init)
		slog.Info("[pqc] scheduling establish",
			"peer", shortKey(p.PublicKey.String()),
			"overlay", overlay,
			"initiator", init)
		m.enqueue(func() { m.establishPeer(key) })
	}
	for _, key := range m.Store.SnapshotKeys() {
		if _, ok := live[key.PeerPublicKey]; !ok {
			m.discardPeerPQ(key, ReasonDisablePQC)
		}
	}
	fmt.Printf("[pqc] OnPeersUpdated done scheduled=%d\n", scheduled)
	slog.Info("[pqc] OnPeersUpdated done", "scheduled", scheduled)
}

// discardPeerPQ clears in-memory PQ state and removes any installed WireGuard
// PSK for a peer that is no longer eligible (enable_pqc off, removed, etc.).
func (m *Manager) discardPeerPQ(key PeerKey, reason string) {
	st, ok := m.Store.Get(key)
	if !ok || st == nil {
		return
	}
	st.mu.Lock()
	hadPSK := st.InstalledPSK != nil || st.PendingPSK != nil || st.PreviousPSK != nil || st.VerifiedProtected
	status := st.Status
	inFlight := st.InFlight
	st.mu.Unlock()
	fmt.Printf("[pqc] discarding peer PQ state peer=%s reason=%s had_psk=%v status=%s\n",
		shortKey(key.PeerPublicKey), reason, hadPSK, status)
	slog.Info("[pqc] discarding peer PQ state",
		"peer", shortKey(key.PeerPublicKey),
		"reason", reason,
		"had_psk", hadPSK)
	if inFlight {
		st.mu.Lock()
		st.Status = StatusRecovering
		st.RecoveryReason = reason
		ScheduleRetry(st)
		st.mu.Unlock()
		return
	}
	if hadPSK {
		if err := m.clearDevicePSK(key.PeerPublicKey); err != nil {
			fmt.Printf("[pqc] clear WireGuard PSK FAILED peer=%s err=%v\n", shortKey(key.PeerPublicKey), err)
			slog.Warn("[pqc] clear WireGuard PSK failed; keeping PQ state", "peer", shortKey(key.PeerPublicKey), "err", err)
			st.mu.Lock()
			st.Status = StatusRecovering
			st.RecoveryReason = reason
			st.FailedStage = "psk_clear"
			st.NextRotation = time.Now().Add(retryAfterFailure)
			st.mu.Unlock()
			return
		}
		fmt.Printf("[pqc] cleared WireGuard PSK peer=%s\n", shortKey(key.PeerPublicKey))
	}
	m.Store.Delete(key)
}

func (m *Manager) clearDevicePSK(peerPubKey string) error {
	if m.WG == nil {
		return nil
	}
	snap, err := m.WG.SnapshotPeer(peerPubKey)
	if err != nil {
		return nil
	}
	enabled := false
	if m.Peers != nil {
		_, _, _, enabled = m.Peers()
	}
	if enabled {
		// Keep PQC pairs off the device until the next PSK is installed.
		return m.WG.RemovePeer(peerPubKey)
	}
	return m.WG.ResetPeerWithPSK(snap, nil)
}

func shortKey(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:8] + "…" + s[len(s)-6:]
}

// OnProcessStartInvalidation sends MQTT invalidate to peers when state was lost.
func (m *Manager) OnProcessStartInvalidation(hostID string, peerHostIDs map[string]string) {
	m.SendInvalidation(hostID, peerHostIDs, ReasonProcessRestart)
}

// SendInvalidation sends WG-wrapped invalidate metadata to PQC-enabled peers.
func (m *Manager) SendInvalidation(hostID string, peerHostIDs map[string]string, reason string) {
	if m.Publish == nil {
		return
	}
	local, peers, _, enabled := m.Peers()
	if !enabled {
		return
	}
	if reason == "" {
		reason = ReasonProcessRestart
	}
	for _, p := range peers {
		if p.Remove || !p.EnablePQC || p.HasExternalPSK {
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
			Reason:         reason,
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
	if st != nil {
		st.mu.Lock()
	}
	ok, why := ShouldAcceptInvalidation(st, sig, m.InstanceID, local, time.Now())
	if st != nil {
		st.mu.Unlock()
	}
	if !ok {
		slog.Info("pqc invalidate rejected", "reason", why, "peer", sig.FromHostPubKey)
		return
	}
	if st == nil {
		st = m.Store.GetOrCreate(key)
	}
	st.mu.Lock()
	hadPSK := st.InstalledPSK != nil || st.PendingPSK != nil || st.PreviousPSK != nil || st.VerifiedProtected
	st.Status = StatusRecovering
	st.RecoveryReason = sig.Reason
	st.mu.Unlock()
	if hadPSK {
		if err := m.clearDevicePSK(key.PeerPublicKey); err != nil {
			slog.Warn("[pqc] invalidate PSK clear failed; keeping state", "peer", shortKey(key.PeerPublicKey), "err", err)
			st.mu.Lock()
			st.FailedStage = "psk_clear"
			st.NextRotation = time.Now().Add(retryAfterFailure)
			st.mu.Unlock()
			return
		}
	}
	st.mu.Lock()
	ClearForRecovery(st, sig.Reason)
	st.mu.Unlock()
	m.enqueue(func() { m.establishPeer(key) })
}

// ReapplyInstalledPSKs after interface recreation.
func (m *Manager) ReapplyInstalledPSKs() {
	if m.WG == nil {
		return
	}
	type pending struct {
		key PeerKey
		psk *[32]byte
	}
	var items []pending
	m.Store.ForEach(func(st *PeerPQState) {
		if st.InstalledPSK == nil {
			return
		}
		items = append(items, pending{key: st.Key, psk: clone32(st.InstalledPSK[:])})
	})
	for _, item := range items {
		if err := m.WG.InstallPSKInPlace(item.key.PeerPublicKey, item.psk); err != nil {
			slog.Warn("pqc reapply psk failed", "peer", item.key.PeerPublicKey, "err", err)
			continue
		}
		m.Store.WithState(item.key, func(st *PeerPQState) {
			st.VerifiedProtected = false
			st.Activation = PhaseInstalled
			st.HandshakeAfter = time.Now()
			st.NextRotation = time.Time{}
		})
		key := item.key
		m.enqueue(func() { m.reverifyOrEstablish(key) })
	}
}

var disableWaitTimeout = 45 * time.Second

// DisableAndClear coordinates disablement.
func (m *Manager) DisableAndClear(reason string) {
	m.disabled.Store(true)
	m.waitForIdle(disableWaitTimeout)
	keys := m.Store.SnapshotKeys()
	for _, key := range keys {
		m.discardPeerPQ(key, reason)
	}
}

func (m *Manager) waitForIdle(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !m.Store.AnyInFlight() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	slog.Warn("[pqc] disable wait timed out with in-flight ops")
}

func (m *Manager) enqueue(fn func()) {
	if m.sem == nil || m.ctx == nil {
		slog.Warn("[pqc] enqueue ignored: manager not started")
		return
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		select {
		case m.sem <- struct{}{}:
			defer func() { <-m.sem }()
		case <-m.ctx.Done():
			slog.Info("[pqc] enqueue cancelled")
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
	type rotateCand struct {
		key   PeerKey
		epoch uint64
	}
	var due []rotateCand
	var retry []PeerKey
	m.Store.ForEach(func(st *PeerPQState) {
		if NeedsReverify(st) {
			retry = append(retry, st.Key)
			return
		}
		if !st.VerifiedProtected || st.Status != StatusActive {
			return
		}
		if st.NextRotation.IsZero() || time.Now().Before(st.NextRotation) {
			return
		}
		due = append(due, rotateCand{key: st.Key, epoch: st.ActiveEpoch})
	})
	for _, key := range retry {
		k := key
		fmt.Printf("[pqc] retry unverified/failed peer=%s\n", shortKey(k.PeerPublicKey))
		m.enqueue(func() { m.reverifyOrEstablish(k) })
	}
	for _, cand := range due {
		act := PeerActivity{}
		if m.Activity != nil {
			act = m.Activity(cand.key.PeerPublicKey)
		}
		var rotate bool
		m.Store.WithState(cand.key, func(st *PeerPQState) {
			rotate = ShouldRotate(st, act, m.RotateIdle)
			if !rotate {
				fmt.Printf("[pqc] rotation deferred peer=%s idle=%v offline=%v rotate_idle=%v next=%s\n",
					shortKey(st.Key.PeerPublicKey), IsIdle(act, 0), act.Offline, m.RotateIdle,
					st.NextRotation.Format(time.RFC3339))
			}
		})
		if !rotate {
			continue
		}
		key := cand.key
		fmt.Printf("[pqc] rotation due peer=%s epoch=%d\n", shortKey(key.PeerPublicKey), cand.epoch)
		m.enqueue(func() { m.rotatePeer(key, local, port) })
	}
}

func (m *Manager) reverifyOrEstablish(key PeerKey) {
	fmt.Printf("[pqc] reverifyOrEstablish begin peer=%s\n", shortKey(key.PeerPublicKey))
	st, ok := m.Store.TryBeginOp(key)
	if !ok {
		fmt.Printf("[pqc] reverify skipped: op in flight peer=%s\n", shortKey(key.PeerPublicKey))
		return
	}
	if m.disabled.Load() {
		m.Store.EndOp(key)
		return
	}
	st.mu.Lock()
	hasPSK := st.InstalledPSK != nil
	verified := st.VerifiedProtected
	if hasPSK && !verified {
		if st.HandshakeAfter.IsZero() {
			st.HandshakeAfter = time.Now()
		}
		if st.Activation != PhaseInstalled {
			st.Activation = PhaseInstalled
		}
	}
	st.mu.Unlock()
	if hasPSK && !verified && m.WG != nil {
		if err := WaitAndVerify(st, m.WG); err == nil {
			st.mu.Lock()
			ScheduleAfterSuccess(st, m.RotationInterval)
			epoch := st.ActiveEpoch
			st.mu.Unlock()
			fmt.Printf("[pqc] reverify SUCCESS peer=%s epoch=%d\n", shortKey(key.PeerPublicKey), epoch)
			m.Store.EndOp(key)
			return
		}
		st.mu.Lock()
		ScheduleRetry(st)
		st.mu.Unlock()
	}
	m.Store.EndOp(key)
	m.establishPeer(key)
}

func (m *Manager) establishPeer(key PeerKey) {
	fmt.Printf("[pqc] establishPeer begin peer=%s\n", shortKey(key.PeerPublicKey))
	st, ok := m.Store.TryBeginOp(key)
	if !ok {
		fmt.Printf("[pqc] establish skipped: op in flight peer=%s\n", shortKey(key.PeerPublicKey))
		return
	}
	defer m.Store.EndOp(key)

	local, peers, _, enabled := m.Peers()
	if !enabled || m.disabled.Load() {
		fmt.Printf("[pqc] establish aborted: disabled\n")
		st.mu.Lock()
		st.Status = StatusDisabled
		st.mu.Unlock()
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
	if !found || peer.Remove || !peer.EnablePQC {
		st.mu.Lock()
		st.Status = StatusFailed
		st.FailedStage = "peer_missing"
		ScheduleRetry(st)
		st.mu.Unlock()
		fmt.Printf("[pqc] establish FAILED peer missing peer=%s found=%v\n",
			shortKey(key.PeerPublicKey), found)
		return
	}
	if !SelectInitiator(local, key.PeerPublicKey) {
		st.mu.Lock()
		st.Status = StatusPending
		ScheduleRetry(st)
		st.mu.Unlock()
		fmt.Printf("[pqc] not initiator — waiting for signal AKE peer=%s\n", shortKey(key.PeerPublicKey))
		return
	}
	st.mu.Lock()
	st.Status = StatusNegotiating
	epoch := st.ActiveEpoch + 1
	st.mu.Unlock()
	fmt.Printf("[pqc] establish START initiator peer=%s via broker signal\n", shortKey(key.PeerPublicKey))
	if err := m.doSignalExchangeAndActivate(st, local, key.PeerPublicKey, ModeInitialReset, epoch); err != nil {
		fmt.Printf("[pqc] establish FAILED peer=%s err=%v\n", shortKey(key.PeerPublicKey), err)
		slog.Warn("[pqc] establish failed", "peer", shortKey(key.PeerPublicKey), "err", err)
		st.mu.Lock()
		st.Status = StatusFailed
		st.FailedStage = "establish"
		ScheduleRetry(st)
		st.mu.Unlock()
		return
	}
	st.mu.Lock()
	ScheduleAfterSuccess(st, m.RotationInterval)
	activeEpoch := st.ActiveEpoch
	verified := st.VerifiedProtected
	st.mu.Unlock()
	fmt.Printf("[pqc] establish SUCCESS peer=%s epoch=%d verified=%v\n",
		shortKey(key.PeerPublicKey), activeEpoch, verified)
}

func (m *Manager) rotatePeer(key PeerKey, local string, port int) {
	fmt.Printf("[pqc] rotatePeer begin peer=%s\n", shortKey(key.PeerPublicKey))
	st, ok := m.Store.TryBeginOp(key)
	if !ok {
		fmt.Printf("[pqc] rotate skipped: op in flight peer=%s\n", shortKey(key.PeerPublicKey))
		return
	}
	defer m.Store.EndOp(key)
	st.mu.Lock()
	unresolved := ActivationUnresolved(st) || !st.VerifiedProtected
	epoch := st.ActiveEpoch + 1
	st.mu.Unlock()
	if unresolved {
		fmt.Printf("[pqc] rotate skipped: unresolved/unverified peer=%s\n", shortKey(key.PeerPublicKey))
		return
	}
	_, peers, _, enabled := m.Peers()
	if !enabled || m.disabled.Load() {
		return
	}
	var peer ActualPeer
	for _, p := range peers {
		if p.PublicKey.String() == key.PeerPublicKey {
			peer = p
			break
		}
	}
	if peer.OverlayIP == nil || !peer.EnablePQC {
		fmt.Printf("[pqc] rotate skipped: no overlay or enable_pqc=false peer=%s\n", shortKey(key.PeerPublicKey))
		st.mu.Lock()
		st.Status = StatusActive
		st.NextRotation = NextRotationTime(m.RotationInterval, DefaultRotationJitter)
		st.mu.Unlock()
		return
	}
	if !SelectInitiator(local, key.PeerPublicKey) {
		fmt.Printf("[pqc] rotate skipped: not initiator peer=%s\n", shortKey(key.PeerPublicKey))
		st.mu.Lock()
		st.Status = StatusActive
		st.NextRotation = NextRotationTime(m.RotationInterval, DefaultRotationJitter)
		st.mu.Unlock()
		return
	}
	st.mu.Lock()
	st.Status = StatusRotating
	st.mu.Unlock()
	fmt.Printf("[pqc] rotate START peer=%s overlay=%s:%d epoch=%d\n",
		shortKey(key.PeerPublicKey), peer.OverlayIP, port, epoch)
	if err := m.doExchangeAndActivate(st, peer.OverlayIP, port, local, key.PeerPublicKey, ModeInplaceRotate, epoch); err != nil {
		fmt.Printf("[pqc] rotate FAILED peer=%s err=%v\n", shortKey(key.PeerPublicKey), err)
		st.mu.Lock()
		st.Status = StatusActive
		st.FailedStage = "rotate"
		st.NextRotation = NextRotationTime(m.RotationInterval, DefaultRotationJitter)
		st.mu.Unlock()
		return
	}
	st.mu.Lock()
	ScheduleAfterSuccess(st, m.RotationInterval)
	activeEpoch := st.ActiveEpoch
	st.mu.Unlock()
	fmt.Printf("[pqc] rotate SUCCESS peer=%s epoch=%d\n", shortKey(key.PeerPublicKey), activeEpoch)
}

func (m *Manager) doExchangeAndActivate(st *PeerPQState, overlay net.IP, port int, local, peer string, mode string, epoch uint64) error {
	auth := &TransportAuth{LocalWGPK: local, Peers: mustPeers(m)}
	if err := auth.AuthorizeOutboundDialTarget(peer, overlay); err != nil {
		slog.Warn("[pqc] outbound auth failed", "peer", shortKey(peer), "overlay", overlay, "err", err)
		return err
	}
	fmt.Printf("[pqc] dialing metrics TCP %s:%d peer=%s\n", overlay, port, shortKey(peer))
	conn, err := DialMetrics(overlay, port, peer, local, defaultPQTimeout)
	if err != nil {
		fmt.Printf("[pqc] dial FAILED: %v\n", err)
		slog.Warn("[pqc] dial metrics failed", "overlay", overlay.String(), "port", port, "err", err)
		return err
	}
	defer conn.Close()
	fmt.Printf("[pqc] metrics TCP connected peer=%s\n", shortKey(peer))
	return m.runExchangeAndActivate(st, conn, local, peer, mode, epoch)
}

func (m *Manager) doSignalExchangeAndActivate(st *PeerPQState, local, peer string, mode string, epoch uint64) error {
	pipe, err := m.openSignalPipe(peer)
	if err != nil {
		return err
	}
	defer m.closeSignalPipe(peer, pipe)
	fmt.Printf("[pqc] broker signal AKE start peer=%s\n", shortKey(peer))
	return m.runExchangeAndActivate(st, pipe, local, peer, mode, epoch)
}

func (m *Manager) runExchangeAndActivate(st *PeerPQState, conn FrameIO, local, peer string, mode string, epoch uint64) error {
	caps := EncodeCapabilities(CapabilitiesPayload{
		Version:    ProtocolVersion,
		Suite:      AlgorithmSuite,
		Enabled:    true,
		LocalWGPK:  local,
		InstanceID: m.InstanceID,
	})
	if err := conn.WriteFrame(MsgCapabilities, caps); err != nil {
		slog.Warn("[pqc] write capabilities failed", "err", err)
		return err
	}
	capResp, err := conn.ReadFrame()
	if err != nil {
		fmt.Printf("[pqc] read capabilities FAILED (peer closed or not PQ-capable): %v\n", err)
		slog.Warn("[pqc] read capabilities failed (peer may be legacy)", "err", err)
		return fmt.Errorf("pqc: read capabilities: %w", err)
	}
	if capResp.Type != MsgCapabilities {
		st.mu.Lock()
		st.Status = StatusLegacy
		st.mu.Unlock()
		slog.Info("[pqc] peer not PQ-capable (unexpected msg type)", "type", capResp.Type)
		return errLegacy
	}
	remoteCaps, err := DecodeCapabilities(capResp.Payload)
	if err != nil {
		return err
	}
	slog.Info("[pqc] remote capabilities",
		"enabled", remoteCaps.Enabled,
		"suite", remoteCaps.Suite,
		"version", remoteCaps.Version)
	if !remoteCaps.Enabled || remoteCaps.Suite != AlgorithmSuite {
		st.mu.Lock()
		st.Status = StatusLegacy
		st.mu.Unlock()
		slog.Info("[pqc] peer PQ disabled or suite mismatch")
		return errLegacy
	}

	slog.Info("[pqc] starting X-Wing exchange", "mode", mode, "epoch", epoch)
	keys, exchangeID, err := RunInitiatorExchange(conn, local, peer, epoch, caps, m.Replay)
	if err != nil {
		slog.Warn("[pqc] exchange failed", "err", err)
		return err
	}
	if m.disabled.Load() {
		keys.Zero()
		return errLegacy
	}
	st.mu.Lock()
	ApplyNegotiatedKeys(st, keys, exchangeID, epoch, mode)
	var activateKey *[32]byte
	if st.ActivateKey != nil {
		activateKey = clone32(st.ActivateKey[:])
	}
	st.mu.Unlock()
	keys.Zero()
	slog.Info("[pqc] exchange confirmed — pending PSK ready", "mode", mode, "epoch", epoch)

	// Coordinate activation
	if activateKey == nil {
		return errNoActivateKey
	}
	mac := ActivationMAC(activateKey[:], exchangeID, epoch, mode)
	if err := conn.WriteFrame(MsgActivatePrepare, EncodeActivation(ActivationPayload{
		ExchangeID: exchangeID, Epoch: epoch, Mode: mode, MAC: mac,
	})); err != nil {
		return err
	}
	ack, err := conn.ReadFrame()
	if err != nil {
		slog.Warn("[pqc] activation ack read failed", "err", err)
		return err
	}
	if ack.Type != MsgActivateAck {
		slog.Warn("[pqc] bad activation ack type", "type", ack.Type)
		return errBadActivate
	}
	if m.disabled.Load() {
		return errLegacy
	}
	slog.Info("[pqc] installing PSK into WireGuard", "mode", mode)
	if err := InstallPending(st, m.WG); err != nil {
		slog.Warn("[pqc] WireGuard PSK install failed", "err", err)
		return err
	}
	if m.disabled.Load() {
		_ = m.clearDevicePSK(peer)
		return errLegacy
	}
	_ = conn.WriteFrame(MsgActivateCommit, EncodeActivation(ActivationPayload{
		ExchangeID: exchangeID, Epoch: epoch, Mode: mode, MAC: mac,
	}))
	slog.Info("[pqc] waiting for handshake verification")
	if err := WaitAndVerify(st, m.WG); err != nil {
		slog.Warn("[pqc] activation verify failed", "err", err)
		return err
	}
	st.mu.Lock()
	activeEpoch := st.ActiveEpoch
	st.mu.Unlock()
	slog.Info("[pqc] activation verified", "peer", shortKey(peer), "epoch", activeEpoch)
	return nil
}

func (m *Manager) probeCapabilities(overlay net.IP, port int, peer, local string, wantNegotiate bool) error {
	fmt.Printf("[pqc] probe dial %s:%d peer=%s want_negotiate=%v\n", overlay, port, shortKey(peer), wantNegotiate)
	conn, err := DialMetrics(overlay, port, peer, local, defaultPQTimeout)
	if err != nil {
		fmt.Printf("[pqc] probe dial FAILED: %v\n", err)
		slog.Warn("[pqc] probe dial failed", "overlay", overlay.String(), "port", port, "err", err)
		return err
	}
	defer conn.Close()
	if err := conn.WriteFrame(MsgStatus, EncodeStatus(StatusPayload{
		LocalWGPK: local, State: string(StatusPending), InstanceID: m.InstanceID, WantNegotiate: wantNegotiate,
	})); err != nil {
		fmt.Printf("[pqc] probe status write FAILED: %v\n", err)
		return err
	}
	fmt.Printf("[pqc] probe status sent to %s\n", shortKey(peer))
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
	return m.handleResponderSession(conn, first, peer)
}

func (m *Manager) handleResponderSession(conn FrameIO, first Frame, peer ActualPeer) error {
	local, _, _, enabled := m.Peers()
	fmt.Printf("[pqc] responder session start peer=%s first_type=%d enabled=%v\n",
		shortKey(peer.PublicKey.String()), first.Type, enabled)
	if !enabled || m.disabled.Load() {
		return errLegacy
	}
	key := PeerKey{LocalPublicKey: local, PeerPublicKey: peer.PublicKey.String()}
	st, ok := m.Store.TryBeginOp(key)
	if !ok {
		fmt.Printf("[pqc] responder: op already in flight for %s\n", shortKey(key.PeerPublicKey))
		return nil
	}
	defer m.Store.EndOp(key)

	localCaps := EncodeCapabilities(CapabilitiesPayload{
		Version: ProtocolVersion, Suite: AlgorithmSuite, Enabled: true,
		LocalWGPK: local, InstanceID: m.InstanceID,
	})

	// Transcript must bind the same capabilities blob on both sides. The
	// initiator includes the caps it sent; the responder must reuse that
	// exact wire payload (not its own LocalWGPK/InstanceID caps).
	transcriptCaps := localCaps
	frame := first
	if frame.Type == MsgCapabilities {
		remoteCaps, err := DecodeCapabilities(frame.Payload)
		if err != nil {
			fmt.Printf("[pqc] responder: bad initiator caps: %v\n", err)
			return err
		}
		if !remoteCaps.Enabled || remoteCaps.Suite != AlgorithmSuite {
			fmt.Printf("[pqc] responder: initiator PQ disabled or suite mismatch\n")
			return errLegacy
		}
		transcriptCaps = append([]byte{}, frame.Payload...)
		_ = conn.WriteFrame(MsgCapabilities, localCaps)
		frame, err = conn.ReadFrame()
		if err != nil {
			fmt.Printf("[pqc] responder: read after caps FAILED: %v\n", err)
			return err
		}
		fmt.Printf("[pqc] responder: next frame type=%d\n", frame.Type)
	}
	if frame.Type == MsgStatus {
		fmt.Printf("[pqc] responder: got status frame (negotiate probe)\n")
		return nil
	}
	if frame.Type != MsgExchangeInit {
		fmt.Printf("[pqc] responder: unexpected frame type=%d\n", frame.Type)
		return nil
	}
	st.mu.Lock()
	st.Status = StatusNegotiating
	st.mu.Unlock()
	fmt.Printf("[pqc] responder: running X-Wing exchange\n")
	keys, exchangeID, epoch, err := RunResponderExchange(conn, frame, local, peer.PublicKey.String(), transcriptCaps, m.Replay)
	if err != nil {
		fmt.Printf("[pqc] responder exchange FAILED: %v\n", err)
		st.mu.Lock()
		st.Status = StatusFailed
		ScheduleRetry(st)
		st.mu.Unlock()
		return err
	}
	st.mu.Lock()
	mode := ModeInitialReset
	if st.VerifiedProtected || st.InstalledPSK != nil {
		mode = ModeInplaceRotate
	}
	ApplyNegotiatedKeys(st, keys, exchangeID, epoch, mode)
	st.mu.Unlock()
	keys.Zero()
	fmt.Printf("[pqc] responder: exchange ok mode=%s epoch=%d\n", mode, epoch)

	prep, err := conn.ReadFrame()
	if err != nil {
		fmt.Printf("[pqc] responder: activate prepare read FAILED: %v\n", err)
		return err
	}
	if prep.Type != MsgActivatePrepare {
		fmt.Printf("[pqc] responder: bad prepare type=%d\n", prep.Type)
		return errBadActivate
	}
	act, err := DecodeActivation(prep.Payload)
	if err != nil {
		return err
	}
	st.mu.Lock()
	var activateKey *[32]byte
	if st.ActivateKey != nil {
		activateKey = clone32(st.ActivateKey[:])
	}
	st.mu.Unlock()
	if activateKey == nil || !EqualMAC(act.MAC, ActivationMAC(activateKey[:], act.ExchangeID, act.Epoch, act.Mode)) {
		fmt.Printf("[pqc] responder: activate MAC mismatch\n")
		return errBadActivate
	}
	mode = act.Mode
	st.mu.Lock()
	st.ActivationMode = mode
	st.mu.Unlock()
	_ = conn.WriteFrame(MsgActivateAck, EncodeActivation(act))
	if m.disabled.Load() {
		return errLegacy
	}
	fmt.Printf("[pqc] responder: installing PSK mode=%s\n", mode)
	if err := InstallPending(st, m.WG); err != nil {
		fmt.Printf("[pqc] responder: WG install FAILED: %v\n", err)
		st.mu.Lock()
		st.Status = StatusFailed
		ScheduleRetry(st)
		st.mu.Unlock()
		return err
	}
	if m.disabled.Load() {
		_ = m.clearDevicePSK(peer.PublicKey.String())
		return errLegacy
	}
	_, _ = conn.ReadFrame()
	if err := WaitAndVerify(st, m.WG); err != nil {
		fmt.Printf("[pqc] responder: verify FAILED: %v\n", err)
		st.mu.Lock()
		ScheduleRetry(st)
		st.mu.Unlock()
		return err
	}
	st.mu.Lock()
	ScheduleAfterSuccess(st, m.RotationInterval)
	activeEpoch := st.ActiveEpoch
	verified := st.VerifiedProtected
	st.mu.Unlock()
	fmt.Printf("[pqc] responder SUCCESS peer=%s epoch=%d verified=%v\n",
		shortKey(peer.PublicKey.String()), activeEpoch, verified)
	return nil
}

// HandleSignalFrame processes one decrypted PQ frame received over the broker.
func (m *Manager) HandleSignalFrame(peerPubKey string, frame Frame) {
	if m == nil {
		return
	}
	m.signalMu.Lock()
	pipe := m.signalPipes[peerPubKey]
	m.signalMu.Unlock()
	if pipe != nil {
		pipe.Deliver(frame)
		return
	}
	if frame.Type != MsgCapabilities && frame.Type != MsgExchangeInit {
		slog.Debug("[pqc] ignoring unexpected signal frame", "peer", shortKey(peerPubKey), "type", frame.Type)
		return
	}
	_, peers, _, enabled := m.Peers()
	if !enabled || m.disabled.Load() {
		return
	}
	var peer ActualPeer
	found := false
	for _, p := range peers {
		if p.PublicKey.String() == peerPubKey {
			peer = p
			found = true
			break
		}
	}
	if !found || peer.Remove || !peer.EnablePQC {
		return
	}
	local, _, _, _ := m.Peers()
	if SelectInitiator(local, peerPubKey) {
		// The designated initiator should not start a responder session.
		return
	}
	go m.runSignalResponder(peer, frame)
}

func (m *Manager) runSignalResponder(peer ActualPeer, first Frame) {
	pipe, err := m.openSignalPipe(peer.PublicKey.String())
	if err != nil {
		slog.Warn("[pqc] signal responder pipe failed", "peer", shortKey(peer.PublicKey.String()), "err", err)
		return
	}
	defer m.closeSignalPipe(peer.PublicKey.String(), pipe)
	if err := m.handleResponderSession(pipe, first, peer); err != nil {
		slog.Warn("[pqc] signal responder failed", "peer", shortKey(peer.PublicKey.String()), "err", err)
	}
}

func (m *Manager) openSignalPipe(peer string) (*SignalPipe, error) {
	if m.PublishFrame == nil {
		return nil, errLegacy
	}
	pipe := NewSignalPipe(peer, func(frame Frame) error {
		return m.PublishFrame(peer, frame)
	}, defaultSignalTimeout)
	m.signalMu.Lock()
	defer m.signalMu.Unlock()
	if m.signalPipes == nil {
		m.signalPipes = make(map[string]*SignalPipe)
	}
	if old := m.signalPipes[peer]; old != nil {
		old.Close()
	}
	m.signalPipes[peer] = pipe
	return pipe, nil
}

func (m *Manager) closeSignalPipe(peer string, pipe *SignalPipe) {
	m.signalMu.Lock()
	if m.signalPipes[peer] == pipe {
		delete(m.signalPipes, peer)
	}
	m.signalMu.Unlock()
	pipe.Close()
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
