package wireguard

import (
	"fmt"
	"net"
	"time"

	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/pqc"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// PQCController adapts netclient WireGuard helpers to pqc.WireGuardController.
type PQCController struct{}

func (PQCController) SnapshotPeer(peerPubKey string) (wgtypes.PeerConfig, error) {
	wgMutex.Lock()
	defer wgMutex.Unlock()
	return snapshotPeerLocked(peerPubKey)
}

func snapshotPeerLocked(peerPubKey string) (wgtypes.PeerConfig, error) {
	peer, err := GetPeer(ncutils.GetInterfaceName(), peerPubKey)
	if err != nil {
		return wgtypes.PeerConfig{}, err
	}
	allowed := make([]net.IPNet, len(peer.AllowedIPs))
	copy(allowed, peer.AllowedIPs)
	var ka *time.Duration
	if peer.PersistentKeepaliveInterval > 0 {
		d := peer.PersistentKeepaliveInterval
		ka = &d
	}
	var ep *net.UDPAddr
	if peer.Endpoint != nil {
		cp := *peer.Endpoint
		ep = &cp
	}
	cfg := wgtypes.PeerConfig{
		PublicKey:                   peer.PublicKey,
		Endpoint:                    ep,
		AllowedIPs:                  allowed,
		ReplaceAllowedIPs:           true,
		PersistentKeepaliveInterval: ka,
	}
	var zero wgtypes.Key
	if peer.PresharedKey != zero {
		k := peer.PresharedKey
		cfg.PresharedKey = &k
	}
	return cfg, nil
}

func (PQCController) InstallPSKInPlace(peerPubKey string, psk *[32]byte) error {
	pk, err := wgtypes.ParseKey(peerPubKey)
	if err != nil {
		return err
	}
	cfg := wgtypes.PeerConfig{
		PublicKey:    pk,
		UpdateOnly:   true,
		PresharedKey: pqc.PSKKey(psk),
	}
	return UpdatePeer(&cfg)
}

func (PQCController) ResetPeerWithPSK(snapshot wgtypes.PeerConfig, psk *[32]byte) error {
	wgMutex.Lock()
	defer wgMutex.Unlock()

	live, err := snapshotPeerLocked(snapshot.PublicKey.String())
	if err == nil {
		snapshot = live
	}

	remove := snapshot
	remove.Remove = true
	remove.UpdateOnly = false
	remove.PresharedKey = nil
	if err := updatePeerUnlocked(&remove); err != nil {
		return fmt.Errorf("pqc remove peer: %w", err)
	}
	add := snapshot
	add.Remove = false
	add.UpdateOnly = false
	add.ReplaceAllowedIPs = true
	add.PresharedKey = pqc.PSKKey(psk)
	if err := updatePeerUnlocked(&add); err != nil {
		rollback := snapshot
		rollback.Remove = false
		rollback.UpdateOnly = false
		rollback.ReplaceAllowedIPs = true
		if rbErr := updatePeerUnlocked(&rollback); rbErr != nil {
			return fmt.Errorf("pqc add peer: %w (rollback failed: %v)", err, rbErr)
		}
		return fmt.Errorf("pqc add peer: %w", err)
	}
	return nil
}

func (PQCController) HandshakeTime(peerPubKey string) (time.Time, error) {
	peer, err := GetPeer(ncutils.GetInterfaceName(), peerPubKey)
	if err != nil {
		return time.Time{}, err
	}
	return peer.LastHandshakeTime, nil
}

func (PQCController) ReceiveBytes(peerPubKey string) (int64, error) {
	peer, err := GetPeer(ncutils.GetInterfaceName(), peerPubKey)
	if err != nil {
		return 0, err
	}
	return int64(peer.ReceiveBytes), nil
}
