package pqc

import (
	"math/rand"
	"time"
)

const (
	DefaultRotationInterval = 120 * time.Second
	DefaultRotationJitter   = 0.10
	MinRotationInterval     = 60 * time.Second
	MaxRotationInterval     = 24 * time.Hour
	DefaultWorkerCount      = 16
	PreviousPSKRetain       = 30 * time.Second
)

// ClampRotationInterval enforces safe bounds.
func ClampRotationInterval(d time.Duration) time.Duration {
	if d < MinRotationInterval {
		return MinRotationInterval
	}
	if d > MaxRotationInterval {
		return MaxRotationInterval
	}
	return d
}

// NextRotationTime returns now + interval with ±jitter fraction.
func NextRotationTime(interval time.Duration, jitterFrac float64) time.Time {
	interval = ClampRotationInterval(interval)
	if jitterFrac <= 0 {
		jitterFrac = DefaultRotationJitter
	}
	delta := time.Duration(float64(interval) * jitterFrac)
	off := time.Duration(0)
	if delta > 0 {
		off = time.Duration(rand.Int63n(int64(2*delta)+1)) - delta
	}
	return time.Now().Add(interval + off)
}

// PeerActivity is used to defer rotation for idle peers.
type PeerActivity struct {
	LastAppRx     time.Time
	LastAppTx     time.Time
	LastHandshake time.Time
	Offline       bool
}

// IsIdle reports whether the peer should defer rotation.
// Prefer app Rx/Tx when available. When those are unset (Phase 1 has no flow
// counters wired), a fresh WireGuard handshake means the peer is online and
// eligible — otherwise keepalive-only peers would never rotate.
func IsIdle(act PeerActivity, idleAfter time.Duration) bool {
	if act.Offline {
		return true
	}
	if idleAfter <= 0 {
		idleAfter = 5 * time.Minute
	}
	latest := act.LastAppRx
	if act.LastAppTx.After(latest) {
		latest = act.LastAppTx
	}
	if latest.IsZero() {
		if !act.LastHandshake.IsZero() && time.Since(act.LastHandshake) <= 3*time.Minute {
			return false
		}
		return true
	}
	return time.Since(latest) > idleAfter
}

// ShouldRotate returns true when the peer is due and eligible.
// Caller must hold st.mu.
func ShouldRotate(st *PeerPQState, act PeerActivity, rotateIdle bool) bool {
	if st == nil || !st.VerifiedProtected || st.Status != StatusActive {
		return false
	}
	if ActivationUnresolved(st) {
		return false
	}
	if st.InFlight {
		return false
	}
	if time.Now().Before(st.NextRotation) {
		return false
	}
	if !rotateIdle && IsIdle(act, 0) {
		return false
	}
	return true
}

// NeedsReverify reports whether an installed PSK still needs handshake verification
// or a failed/unverified peer should be retried.
// Caller must hold st.mu.
func NeedsReverify(st *PeerPQState) bool {
	if st == nil || st.InFlight {
		return false
	}
	if st.InstalledPSK != nil && !st.VerifiedProtected {
		if !st.NextRotation.IsZero() && time.Now().Before(st.NextRotation) {
			return false
		}
		return true
	}
	if st.Status == StatusFailed || st.Status == StatusRecovering || st.Status == StatusPending || st.Status == StatusActivating {
		if !st.NextRotation.IsZero() && time.Now().Before(st.NextRotation) {
			return false
		}
		return true
	}
	return false
}

// ScheduleAfterSuccess sets the next rotation deadline.
// Caller must hold st.mu.
func ScheduleAfterSuccess(st *PeerPQState, interval time.Duration) {
	st.LastRotation = time.Now()
	st.NextRotation = NextRotationTime(interval, DefaultRotationJitter)
	st.Status = StatusActive
}
