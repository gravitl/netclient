package pqc

// CapabilityClass distinguishes remote peer PQ support.
type CapabilityClass string

const (
	CapEnabled       CapabilityClass = "capable_enabled"
	CapDisabled      CapabilityClass = "capable_disabled"
	CapLegacy        CapabilityClass = "legacy_or_unsupported"
	CapUnreachable   CapabilityClass = "temporarily_unreachable"
	CapFailed        CapabilityClass = "failed_negotiation"
	CapUnknown       CapabilityClass = "unknown"
)

// PeerDiag is non-secret diagnostic info for logging/UI.
type PeerDiag struct {
	PeerPublicKey       string `json:"peer_public_key"`
	Status              string `json:"status"`
	VerifiedProtection  bool   `json:"verified_protection"`
	ActivationPhase     string `json:"activation_phase"`
	ProtocolVersion     uint16 `json:"protocol_version"`
	AlgorithmSuite      string `json:"algorithm_suite"`
	ActiveEpoch         uint64 `json:"active_epoch"`
	PendingEpoch        uint64 `json:"pending_epoch"`
	InstalledPSKAgeSec  int64  `json:"installed_psk_age_sec"`
	PendingDurationSec  int64  `json:"pending_duration_sec"`
	LastRotationUnix    int64  `json:"last_rotation_unix"`
	NextRotationUnix    int64  `json:"next_rotation_unix"`
	FailedStage         string `json:"failed_stage,omitempty"`
	RecoveryReason      string `json:"recovery_reason,omitempty"`
	Capability          string `json:"capability,omitempty"`
}
