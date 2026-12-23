package pqc

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Recovery reasons for MQTT invalidation (non-secret).
const (
	ReasonProcessRestart = "PROCESS_RESTART"
	ReasonDaemonReset    = "DAEMON_RESET"
	ReasonPSKDesync      = "PSK_DESYNC"
	ReasonDisablePQC     = "DISABLE_PQC"
	ReasonCompromise     = "SUSPECTED_COMPROMISE"
)

// InvalidateSignal is metadata for MQTT recovery (no secrets).
type InvalidateSignal struct {
	Action         string
	FromHostID     string
	ToHostID       string
	FromHostPubKey string
	ToHostPubKey   string
	FromNodeID     string
	ToNodeID       string
	NetworkID      string
	InstanceID     string
	RecoveryID     string
	Reason         string
	KeyEpoch       uint64
	ExpiryUnix     int64
	TimeStamp      int64
}

// NewRecoveryID returns a fresh random recovery identifier.
func NewRecoveryID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// RecoveryFresh reports whether a signal is still within its expiry window.
func RecoveryFresh(expiryUnix, nowUnix int64) bool {
	if expiryUnix == 0 {
		return true
	}
	return nowUnix <= expiryUnix
}

// ShouldAcceptInvalidation decides if a remote invalidate may clear local state.
// Stale signals must not clear a newer healthy session.
// localWGPK is this host's WireGuard public key and must match the signal recipient.
func ShouldAcceptInvalidation(st *PeerPQState, sig InvalidateSignal, localInstance, localWGPK string, now time.Time) (bool, string) {
	if sig.RecoveryID == "" {
		return false, "missing_recovery_id"
	}
	if sig.FromHostPubKey == "" {
		return false, "missing_sender"
	}
	if localWGPK == "" || sig.ToHostPubKey == "" || sig.ToHostPubKey != localWGPK {
		return false, "recipient_mismatch"
	}
	if !RecoveryFresh(sig.ExpiryUnix, now.Unix()) {
		return false, "expired"
	}
	if sig.InstanceID != "" && sig.InstanceID == localInstance {
		return false, "same_instance"
	}
	// If we already have a verified session established after the signal timestamp, reject.
	if st != nil && st.VerifiedProtected && st.InstalledAt.Unix() > sig.TimeStamp && sig.TimeStamp > 0 {
		return false, "newer_local_session"
	}
	return true, ""
}

// ClearForRecovery wipes PQ secrets and marks recovering.
func ClearForRecovery(st *PeerPQState, reason string) {
	if st == nil {
		return
	}
	st.ClearSecrets()
	st.Status = StatusRecovering
	st.RecoveryReason = reason
	st.VerifiedProtected = false
	st.Activation = PhaseNone
}
