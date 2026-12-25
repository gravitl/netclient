package pqc

import (
	"errors"
	"time"
)

const (
	ModeInitialReset  = "initial-reset"
	ModeInplaceRotate = "inplace-rotate"
	verifyGrace       = 2 * time.Second
	verifyWait        = 15 * time.Second
	verifyPoll        = 500 * time.Millisecond
)

// ApplyNegotiatedKeys stores pending secrets after successful AKE confirmation.
// Caller must hold st.mu.
func ApplyNegotiatedKeys(st *PeerPQState, keys DerivedKeys, exchangeID []byte, epoch uint64, mode string) {
	clear32(st.PendingPSK)
	st.PendingPSK = clone32(keys.PSK[:])
	st.PendingEpoch = epoch
	st.ExchangeID = append([]byte{}, exchangeID...)
	st.MACKey = clone32(keys.MAC[:])
	st.ConfirmKey = clone32(keys.Confirm[:])
	st.ActivateKey = clone32(keys.Activate[:])
	st.Activation = PhaseNegotiated
	st.ActivationMode = mode
	st.PendingSince = time.Now()
	st.Status = StatusActivating
	st.FailedStage = ""
}

// InstallPending configures WireGuard with PendingPSK (reset or in-place).
// Caller must not hold st.mu.
func InstallPending(st *PeerPQState, wg WireGuardController) error {
	if st == nil {
		return errors.New("pqc: no pending psk")
	}
	st.mu.Lock()
	if st.PendingPSK == nil {
		st.mu.Unlock()
		return errors.New("pqc: no pending psk")
	}
	if st.Activation != PhaseNegotiated && st.Activation != PhaseInstalled {
		st.mu.Unlock()
		return errors.New("pqc: not negotiated")
	}
	peer := st.Key.PeerPublicKey
	mode := st.ActivationMode
	pending := clone32(st.PendingPSK[:])
	commit := time.Now()
	st.HandshakeAfter = commit
	st.mu.Unlock()

	switch mode {
	case ModeInitialReset, "":
		if err := wg.ConfigurePeerWithPSK(peer, pending); err != nil {
			st.mu.Lock()
			st.FailedStage = "peer_reset"
			st.Status = StatusFailed
			ScheduleRetry(st)
			st.mu.Unlock()
			return err
		}
	case ModeInplaceRotate:
		if err := wg.InstallPSKInPlace(peer, pending); err != nil {
			st.mu.Lock()
			st.FailedStage = "inplace_install"
			st.Status = StatusFailed
			ScheduleRetry(st)
			st.mu.Unlock()
			return err
		}
	default:
		return errors.New("pqc: unknown activation mode")
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	// Pending becomes Installed only through this coordinated path.
	clear32(st.PreviousPSK)
	st.PreviousPSK = st.InstalledPSK
	st.InstalledPSK = clone32(pending[:])
	// Keep PendingPSK until verified so we do not lose the candidate on failure.
	st.Activation = PhaseInstalled
	st.InstalledAt = commit
	st.VerifiedProtected = false // installed ≠ verified
	return nil
}

// WaitAndVerify waits for a post-commit handshake heuristic, then promotes.
// Caller must not hold st.mu.
func WaitAndVerify(st *PeerPQState, wg WireGuardController) error {
	if st == nil {
		return errors.New("pqc: not installed")
	}
	st.mu.Lock()
	if st.Activation != PhaseInstalled {
		st.mu.Unlock()
		return errors.New("pqc: not installed")
	}
	peer := st.Key.PeerPublicKey
	handshakeAfter := st.HandshakeAfter
	st.mu.Unlock()

	deadline := time.Now().Add(verifyWait)
	for time.Now().Before(deadline) {
		ok, reason, err := VerifyActivationHeuristic(wg, peer, handshakeAfter, verifyGrace)
		if err != nil {
			st.mu.Lock()
			st.FailedStage = "verify_error"
			st.mu.Unlock()
			return err
		}
		if ok {
			st.mu.Lock()
			st.PromotePending()
			st.FailedStage = ""
			st.mu.Unlock()
			return nil
		}
		_ = reason
		time.Sleep(verifyPoll)
	}
	st.mu.Lock()
	st.FailedStage = "verify_timeout"
	st.Status = StatusFailed
	st.mu.Unlock()
	return errors.New("pqc: activation verification timeout")
}

// AbandonNegotiated drops a negotiated PSK whose activation did not complete.
// The peer may already have installed it, so an installed PSK must be verified by
// a new handshake again; without one the peer is re-established over the broker.
// Caller must hold st.mu.
func AbandonNegotiated(st *PeerPQState) {
	if st == nil || st.Activation != PhaseNegotiated {
		return
	}
	clear32(st.PendingPSK)
	st.PendingPSK = nil
	st.PendingEpoch = 0
	st.VerifiedProtected = false
	if st.InstalledPSK == nil {
		st.Activation = PhaseNone
		return
	}
	st.Activation = PhaseInstalled
	st.HandshakeAfter = time.Now()
}

// ActivationUnresolved reports whether a new rotation must not start.
// Caller must hold st.mu.
func ActivationUnresolved(st *PeerPQState) bool {
	if st == nil {
		return false
	}
	return st.Activation == PhaseNegotiated || st.Activation == PhaseInstalled || st.Status == StatusActivating
}

const retryAfterFailure = 15 * time.Second

// ScheduleRetry sets a short backoff after a failed or unverified activation.
// Caller must hold st.mu.
func ScheduleRetry(st *PeerPQState) {
	if st == nil {
		return
	}
	st.NextRotation = time.Now().Add(retryAfterFailure)
}
