package wireguard

import (
	"fmt"
	"net"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/pqc"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// pqcRemoteEnabled reports whether a peer host has EnablePQC.
// Set from functions to avoid importing proxyuplink from wireguard.
var pqcRemoteEnabled func(peerPubKey string) bool

// SetPQCRemoteEnabledLookup registers the remote EnablePQC lookup used to hold
// PQC peers until the first PSK is installed.
func SetPQCRemoteEnabledLookup(fn func(peerPubKey string) bool) {
	pqcRemoteEnabled = fn
}

func remotePeerEnablePQC(peerPubKey string) bool {
	if pqcRemoteEnabled != nil {
		return pqcRemoteEnabled(peerPubKey)
	}
	if m := pqc.GetManager(); m != nil && m.Peers != nil {
		_, peers, _, _ := m.Peers()
		for _, p := range peers {
			if p.PublicKey.String() == peerPubKey {
				return p.EnablePQC
			}
		}
	}
	return false
}

func holdPQCPeersWithoutPSK(localWGPK string, peers []wgtypes.PeerConfig, replace bool, live map[string]wgtypes.Peer) []wgtypes.PeerConfig {
	out := make([]wgtypes.PeerConfig, 0, len(peers))
	var store *pqc.Store
	if m := pqc.GetManager(); m != nil {
		store = m.Store
	}
	for _, peer := range peers {
		pub := peer.PublicKey.String()
		if peer.Remove || !remotePeerEnablePQC(pub) {
			out = append(out, peer)
			continue
		}
		if peer.PresharedKey != nil {
			var zero wgtypes.Key
			if *peer.PresharedKey != zero {
				out = append(out, peer)
				continue
			}
		}
		if store != nil && store.InstalledPSKFor(pub, localWGPK) != nil {
			out = append(out, peer)
			continue
		}
		if !replace {
			if _, onDevice := live[pub]; onDevice {
				removed := peer
				removed.Remove = true
				out = append(out, removed)
			}
		}
	}
	return out
}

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

func (PQCController) RemovePeer(peerPubKey string) error {
	pk, err := wgtypes.ParseKey(peerPubKey)
	if err != nil {
		return err
	}
	return UpdatePeer(&wgtypes.PeerConfig{PublicKey: pk, Remove: true})
}

func sanitizePeerEndpoint(cfg *wgtypes.PeerConfig) {
	if cfg == nil {
		return
	}
	if cfg.Endpoint != nil && (cfg.Endpoint.IP == nil || cfg.Endpoint.IP.IsUnspecified()) {
		cfg.Endpoint = nil
	}
}

func (PQCController) ConfigurePeerWithPSK(peerPubKey string, psk *[32]byte) error {
	if snap, err := (PQCController{}).SnapshotPeer(peerPubKey); err == nil {
		return (PQCController{}).ResetPeerWithPSK(snap, psk)
	}
	var cfg wgtypes.PeerConfig
	found := false
	for _, p := range config.HostPeersSnapshot() {
		if p.PublicKey.String() == peerPubKey && !p.Remove {
			cfg = p
			found = true
			break
		}
	}
	if !found {
		pk, err := wgtypes.ParseKey(peerPubKey)
		if err != nil {
			return err
		}
		cfg = wgtypes.PeerConfig{PublicKey: pk, ReplaceAllowedIPs: true}
	}
	cfg.Remove = false
	cfg.UpdateOnly = false
	cfg.ReplaceAllowedIPs = true
	cfg.PresharedKey = pqc.PSKKey(psk)
	sanitizePeerEndpoint(&cfg)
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
	sanitizePeerEndpoint(&add)
	if err := updatePeerUnlocked(&add); err != nil {
		rollback := snapshot
		rollback.Remove = false
		rollback.UpdateOnly = false
		rollback.ReplaceAllowedIPs = true
		sanitizePeerEndpoint(&rollback)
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
