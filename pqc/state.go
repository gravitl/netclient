package pqc

import (
	"sync"
	"time"
)

// PQStatus is the operational state for a peer relationship.
type PQStatus string

const (
	StatusDisabled    PQStatus = "PQ_DISABLED"
	StatusLegacy      PQStatus = "PQ_LEGACY"
	StatusPending     PQStatus = "PQ_PENDING"
	StatusNegotiating PQStatus = "PQ_NEGOTIATING"
	StatusActivating  PQStatus = "PQ_ACTIVATING"
	StatusActive      PQStatus = "PQ_ACTIVE"
	StatusRotating    PQStatus = "PQ_ROTATING"
	StatusRecovering  PQStatus = "PQ_RECOVERING"
	StatusFailed      PQStatus = "PQ_FAILED"
)

// ActivationPhase tracks Negotiated → Installed → Verified.
type ActivationPhase string

const (
	PhaseNone       ActivationPhase = ""
	PhaseNegotiated ActivationPhase = "negotiated"
	PhaseInstalled  ActivationPhase = "installed"
	PhaseVerified   ActivationPhase = "verified"
)

// PeerKey indexes PQ state by actual WireGuard identities.
type PeerKey struct {
	LocalPublicKey string
	PeerPublicKey  string
}

func (k PeerKey) String() string {
	return k.LocalPublicKey + "|" + k.PeerPublicKey
}

// PeerPQState is process-local in-memory state for one WG peer relationship.
// Field access is serialized by mu. Callers must not hold mu across network I/O.
// WireGuard configure may be done while holding mu only for short device updates.
type PeerPQState struct {
	mu sync.Mutex

	Key PeerKey

	VerifiedPSK  *[32]byte
	InstalledPSK *[32]byte
	PendingPSK   *[32]byte
	PreviousPSK  *[32]byte

	MACKey      *[32]byte
	ConfirmKey  *[32]byte
	ActivateKey *[32]byte

	ActiveEpoch  uint64
	PendingEpoch uint64
	ExchangeID   []byte

	ProtocolVersion uint16
	AlgorithmSuite  string

	Status            PQStatus
	VerifiedProtected bool
	Activation        ActivationPhase
	ActivationMode    string // initial-reset | inplace-rotate
	FailedStage       string
	RecoveryReason    string

	LastRotation   time.Time
	NextRotation   time.Time
	InstalledAt    time.Time
	PendingSince   time.Time
	LastHandshake  time.Time // observed at install for verification
	HandshakeAfter time.Time // handshake must be after this for verify

	OverlayIP string // assigned overlay IP used for TCP dial/auth

	InFlight        bool
	PendingRecovery bool // wipe/discard requested while an op was in flight
}

// ClearSecrets wipes all key material for the peer.
func (s *PeerPQState) ClearSecrets() {
	if s == nil {
		return
	}
	clear32(s.VerifiedPSK)
	clear32(s.InstalledPSK)
	clear32(s.PendingPSK)
	clear32(s.PreviousPSK)
	clear32(s.MACKey)
	clear32(s.ConfirmKey)
	clear32(s.ActivateKey)
	s.VerifiedPSK = nil
	s.InstalledPSK = nil
	s.PendingPSK = nil
	s.PreviousPSK = nil
	s.MACKey = nil
	s.ConfirmKey = nil
	s.ActivateKey = nil
	s.VerifiedProtected = false
	s.Activation = PhaseNone
	zero(s.ExchangeID)
	s.ExchangeID = nil
}

// PromotePending marks the already-installed pending key as verified.
// InstallPending already moved the prior installed key into PreviousPSK, so
// promotion must keep that rollback material. Without a pending key this is a
// re-verification of the installed key, which only becomes verified again.
func (s *PeerPQState) PromotePending() {
	if s == nil {
		return
	}
	if s.PendingPSK == nil {
		if s.InstalledPSK != nil {
			s.Activation = PhaseVerified
			s.VerifiedProtected = true
			s.Status = StatusActive
		}
		return
	}
	if s.InstalledPSK == nil {
		s.InstalledPSK = clone32(s.PendingPSK[:])
	}
	clear32(s.PendingPSK)
	s.PendingPSK = nil
	s.VerifiedPSK = clone32(s.InstalledPSK[:])
	s.ActiveEpoch = s.PendingEpoch
	s.PendingEpoch = 0
	s.Activation = PhaseVerified
	s.VerifiedProtected = true
	s.Status = StatusActive
	s.InstalledAt = time.Now()
	s.PendingSince = time.Time{}
	s.FailedStage = ""
}

// Store holds all per-peer PQ state for the process.
type Store struct {
	mu    sync.RWMutex
	peers map[string]*PeerPQState
}

func NewStore() *Store {
	return &Store{peers: make(map[string]*PeerPQState)}
}

func (s *Store) Get(key PeerKey) (*PeerPQState, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.peers[key.String()]
	return st, ok
}

func (s *Store) GetOrCreate(key PeerKey) *PeerPQState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getOrCreateLocked(key)
}

func (s *Store) getOrCreateLocked(key PeerKey) *PeerPQState {
	id := key.String()
	if st, ok := s.peers[id]; ok {
		return st
	}
	st := &PeerPQState{
		Key:             key,
		Status:          StatusPending,
		ProtocolVersion: ProtocolVersion,
		AlgorithmSuite:  AlgorithmSuite,
	}
	s.peers[id] = st
	return st
}

func (s *Store) Delete(key PeerKey) {
	s.mu.Lock()
	st, ok := s.peers[key.String()]
	if ok {
		delete(s.peers, key.String())
	}
	s.mu.Unlock()
	if !ok || st == nil {
		return
	}
	st.mu.Lock()
	st.ClearSecrets()
	st.mu.Unlock()
}

// ForEach snapshots peer pointers, then locks each peer while invoking fn.
// fn must not perform WireGuard or network I/O.
func (s *Store) ForEach(fn func(*PeerPQState)) {
	for _, st := range s.snapshotPeers() {
		st.mu.Lock()
		fn(st)
		st.mu.Unlock()
	}
}

func (s *Store) snapshotPeers() []*PeerPQState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*PeerPQState, 0, len(s.peers))
	for _, st := range s.peers {
		out = append(out, st)
	}
	return out
}

// WithState locks one peer and runs fn. Returns false if the peer is absent.
func (s *Store) WithState(key PeerKey, fn func(*PeerPQState)) bool {
	st, ok := s.Get(key)
	if !ok || st == nil {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	fn(st)
	return true
}

// AnyInFlight reports whether any peer currently has an establish/rotate op.
func (s *Store) AnyInFlight() bool {
	busy := false
	s.ForEach(func(st *PeerPQState) {
		if st.InFlight {
			busy = true
		}
	})
	return busy
}

func (s *Store) SnapshotKeys() []PeerKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PeerKey, 0, len(s.peers))
	for _, st := range s.peers {
		out = append(out, st.Key)
	}
	return out
}

// Lock ordering: Store.mu, then PeerPQState.mu. Callers must not hold Store.mu
// across WireGuard configure or network I/O.
func (s *Store) TryBeginOp(key PeerKey) (*PeerPQState, bool) {
	s.mu.Lock()
	st := s.getOrCreateLocked(key)
	s.mu.Unlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.InFlight {
		return st, false
	}
	st.InFlight = true
	return st, true
}

func (s *Store) EndOp(key PeerKey) {
	st, ok := s.Get(key)
	if !ok || st == nil {
		return
	}
	st.mu.Lock()
	st.InFlight = false
	st.mu.Unlock()
}

// InstalledPSKFor returns a copy of the installed PSK for WireGuard merge, or nil.
func (s *Store) InstalledPSKFor(peerPubKey string, localPubKey string) *[32]byte {
	st, ok := s.Get(PeerKey{LocalPublicKey: localPubKey, PeerPublicKey: peerPubKey})
	if !ok || st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.InstalledPSK == nil {
		return nil
	}
	return clone32(st.InstalledPSK[:])
}
