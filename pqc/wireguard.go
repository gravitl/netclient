package pqc

import (
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WireGuardController applies PSK changes without owning routing/DNS.
type WireGuardController interface {
	// SnapshotPeer returns live peer config fields needed to re-add after remove.
	SnapshotPeer(peerPubKey string) (wgtypes.PeerConfig, error)
	// InstallPSKInPlace updates PSK without removing the peer.
	InstallPSKInPlace(peerPubKey string, psk *[32]byte) error
	// ResetPeerWithPSK removes and re-adds a single peer with the given PSK.
	// If psk is nil, the peer is re-added without a PSK (classical).
	ResetPeerWithPSK(snapshot wgtypes.PeerConfig, psk *[32]byte) error
	// ConfigurePeerWithPSK adds or replaces a peer with the given PSK.
	// Used when the peer is not yet on the device because first PSK is held.
	ConfigurePeerWithPSK(peerPubKey string, psk *[32]byte) error
	// RemovePeer deletes a peer from the device without re-adding it.
	RemovePeer(peerPubKey string) error
	// HandshakeTime returns LastHandshakeTime for the peer.
	HandshakeTime(peerPubKey string) (time.Time, error)
	// ReceiveBytes returns cumulative rx bytes if available.
	ReceiveBytes(peerPubKey string) (int64, error)
}

// MergeInstalledPSKs injects InstalledPSK into peer configs before SetPeers.
// Never injects PendingPSK. Marks replaceSessions when replacePeers is true so
// callers can invalidate verified status.
func MergeInstalledPSKs(store *Store, localPubKey string, peers []wgtypes.PeerConfig) []wgtypes.PeerConfig {
	if store == nil {
		return peers
	}
	out := make([]wgtypes.PeerConfig, len(peers))
	copy(out, peers)
	for i := range out {
		if out[i].Remove {
			continue
		}
		// Do not overwrite a non-zero external PSK from the server.
		if out[i].PresharedKey != nil {
			var zero wgtypes.Key
			if *out[i].PresharedKey != zero {
				continue
			}
		}
		psk := store.InstalledPSKFor(out[i].PublicKey.String(), localPubKey)
		if psk == nil {
			continue
		}
		var key wgtypes.Key
		copy(key[:], psk[:])
		k := key
		out[i].PresharedKey = &k
	}
	return out
}

// PSKKey converts *[32]byte to wgtypes.Key pointer.
func PSKKey(psk *[32]byte) *wgtypes.Key {
	if psk == nil {
		return nil
	}
	var k wgtypes.Key
	copy(k[:], psk[:])
	return &k
}

// VerifyActivationHeuristic checks whether a handshake occurred after the install
// commit time. WireGuard does not expose which PSK epoch produced the handshake;
// this heuristic is documented as best-effort (Negotiated/Installed/Verified).
func VerifyActivationHeuristic(wg WireGuardController, peerPubKey string, installCommit time.Time, grace time.Duration) (verified bool, reason string, err error) {
	if wg == nil {
		return false, "no_wg_controller", fmt.Errorf("nil wg controller")
	}
	hs, err := wg.HandshakeTime(peerPubKey)
	if err != nil {
		return false, "handshake_read_error", err
	}
	if hs.IsZero() {
		return false, "no_handshake", nil
	}
	// Require handshake strictly after commit (with small clock skew grace).
	if !hs.After(installCommit.Add(-grace)) {
		return false, "handshake_not_after_commit", nil
	}
	return true, "handshake_after_commit", nil
}
