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
func InstallPending(st *PeerPQState, wg WireGuardController) error {
	if st == nil || st.PendingPSK == nil {
		return errors.New("pqc: no pending psk")
	}
	if st.Activation != PhaseNegotiated && st.Activation != PhaseInstalled {
		return errors.New("pqc: not negotiated")
	}
	peer := st.Key.PeerPublicKey
	commit := time.Now()
	st.HandshakeAfter = commit

	switch st.ActivationMode {
	case ModeInitialReset, "":
		snap, err := wg.SnapshotPeer(peer)
		if err != nil {
			st.FailedStage = "snapshot"
			return err
		}
		if err := wg.ResetPeerWithPSK(snap, st.PendingPSK); err != nil {
			st.FailedStage = "peer_reset"
			return err
		}
	case ModeInplaceRotate:
		if err := wg.InstallPSKInPlace(peer, st.PendingPSK); err != nil {
			st.FailedStage = "inplace_install"
			return err
		}
	default:
		return errors.New("pqc: unknown activation mode")
	}

	// Pending becomes Installed only through this coordinated path.
	clear32(st.PreviousPSK)
	st.PreviousPSK = st.InstalledPSK
	st.InstalledPSK = clone32(st.PendingPSK[:])
	// Keep PendingPSK until verified so we do not lose the candidate on failure.
	st.Activation = PhaseInstalled
	st.InstalledAt = commit
	st.VerifiedProtected = false // installed ≠ verified
	return nil
}

// WaitAndVerify waits for a post-commit handshake heuristic, then promotes.
func WaitAndVerify(st *PeerPQState, wg WireGuardController) error {
	if st == nil || st.Activation != PhaseInstalled {
		return errors.New("pqc: not installed")
	}
	deadline := time.Now().Add(verifyWait)
	for time.Now().Before(deadline) {
		ok, reason, err := VerifyActivationHeuristic(wg, st.Key.PeerPublicKey, st.HandshakeAfter, verifyGrace)
		if err != nil {
			st.FailedStage = "verify_error"
			return err
		}
		if ok {
			st.PromotePending()
			st.FailedStage = ""
			return nil
		}
		_ = reason
		time.Sleep(verifyPoll)
	}
	st.FailedStage = "verify_timeout"
	st.Status = StatusFailed
	return errors.New("pqc: activation verification timeout")
}

// ActivationUnresolved reports whether a new rotation must not start.
func ActivationUnresolved(st *PeerPQState) bool {
	if st == nil {
		return false
	}
	return st.Activation == PhaseNegotiated || st.Activation == PhaseInstalled || st.Status == StatusActivating
}
