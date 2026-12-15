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
type PeerPQState struct {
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

	InFlight bool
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

// PromotePending installs pending into installed/verified slots after verification.
func (s *PeerPQState) PromotePending() {
	if s == nil || s.PendingPSK == nil {
		return
	}
	clear32(s.PreviousPSK)
	s.PreviousPSK = s.InstalledPSK
	s.InstalledPSK = s.PendingPSK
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
	defer s.mu.Unlock()
	id := key.String()
	if st, ok := s.peers[id]; ok {
		st.ClearSecrets()
		delete(s.peers, id)
	}
}

func (s *Store) ForEach(fn func(*PeerPQState)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, st := range s.peers {
		fn(st)
	}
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

// Lock ordering note: callers must not hold Store.mu across WireGuard configure
// or network I/O. Per-peer InFlight is guarded under Store.mu briefly.
func (s *Store) TryBeginOp(key PeerKey) (*PeerPQState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.peers[key.String()]
	if st == nil {
		st = &PeerPQState{
			Key:             key,
			Status:          StatusPending,
			ProtocolVersion: ProtocolVersion,
			AlgorithmSuite:  AlgorithmSuite,
		}
		s.peers[key.String()] = st
	}
	if st.InFlight {
		return st, false
	}
	st.InFlight = true
	return st, true
}

func (s *Store) EndOp(key PeerKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.peers[key.String()]; st != nil {
		st.InFlight = false
	}
}

// InstalledPSKFor returns a copy of the installed PSK for WireGuard merge, or nil.
func (s *Store) InstalledPSKFor(peerPubKey string, localPubKey string) *[32]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.peers[PeerKey{LocalPublicKey: localPubKey, PeerPublicKey: peerPubKey}.String()]
	if st == nil || st.InstalledPSK == nil {
		return nil
	}
	return clone32(st.InstalledPSK[:])
}
