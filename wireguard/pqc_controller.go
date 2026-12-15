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
	return wgtypes.PeerConfig{
		PublicKey:                   peer.PublicKey,
		Endpoint:                    ep,
		AllowedIPs:                  allowed,
		ReplaceAllowedIPs:           true,
		PersistentKeepaliveInterval: ka,
	}, nil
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
	remove := snapshot
	remove.Remove = true
	remove.UpdateOnly = false
	remove.PresharedKey = nil
	if err := UpdatePeer(&remove); err != nil {
		return fmt.Errorf("pqc remove peer: %w", err)
	}
	add := snapshot
	add.Remove = false
	add.UpdateOnly = false
	add.ReplaceAllowedIPs = true
	add.PresharedKey = pqc.PSKKey(psk)
	if err := UpdatePeer(&add); err != nil {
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
