package functions

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/pqc"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

var pqcProcessInvalidateOnce sync.Once

// initPQCManager ensures the process-level PQC singleton exists and is started.
// Safe to call on internal reinits — state is preserved.
func initPQCManager(ctx context.Context) {
	m := pqc.InitManager(
		wireguard.PQCController{},
		publishPQCInvalidate,
		pqcPeerProvider,
		pqcActivityProvider,
	)
	if nc := config.Netclient(); nc != nil && nc.EnablePQC {
		if iv := parseRotationInterval(); iv > 0 {
			m.RotationInterval = iv
		}
		m.Start(ctx)
		m.OnPeersUpdated()
		pqcProcessInvalidateOnce.Do(func() {
			// Coordinate invalidation of obsolete remote PSKs after a cold start.
			peerHosts := map[string]string{}
			for _, n := range config.GetNodes() {
				// Best-effort: host IDs for signals filled when known from peer info later.
				_ = n
			}
			m.OnProcessStartInvalidation(nc.ID.String(), peerHosts)
		})
	}
}

func parseRotationInterval() time.Duration {
	server := config.GetServer(config.CurrServer)
	if server == nil || server.PqcRotationInterval == "" {
		return pqc.DefaultRotationInterval
	}
	d, err := time.ParseDuration(server.PqcRotationInterval)
	if err != nil {
		return pqc.DefaultRotationInterval
	}
	return pqc.ClampRotationInterval(d)
}

func pqcPeerProvider() (localWGPK string, peers []pqc.ActualPeer, metricsPort int, enabled bool) {
	nc := config.Netclient()
	if nc == nil {
		return "", nil, 0, false
	}
	localWGPK = nc.PublicKey.String()
	enabled = nc.EnablePQC
	server := config.GetServer(config.CurrServer)
	metricsPort = 51821
	if server != nil && server.MetricsPort > 0 {
		metricsPort = server.MetricsPort
	}
	for _, p := range nc.HostPeers {
		peers = append(peers, pqc.PeerFromWGConfig(p))
	}
	return localWGPK, peers, metricsPort, enabled
}

func pqcActivityProvider(peerPubKey string) pqc.PeerActivity {
	act := pqc.PeerActivity{}
	hs, err := wireguard.PQCController{}.HandshakeTime(peerPubKey)
	if err != nil {
		act.Offline = true
		return act
	}
	act.LastHandshake = hs
	// Without app-level counters, treat peers with only handshake/keepalive as idle
	// so metrics probes do not force continuous rotation.
	act.LastAppRx = time.Time{}
	act.LastAppTx = time.Time{}
	if !hs.IsZero() && time.Since(hs) < 3*time.Minute {
		act.Offline = false
	} else if hs.IsZero() {
		act.Offline = true
	}
	return act
}

func publishPQCInvalidate(sig pqc.InvalidateSignal) error {
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return nil
	}
	signal := models.Signal{
		Server:         server.Name,
		FromHostPubKey: sig.FromHostPubKey,
		ToHostPubKey:   sig.ToHostPubKey,
		FromHostID:     sig.FromHostID,
		ToHostID:       sig.ToHostID,
		FromNodeID:     sig.FromNodeID,
		ToNodeID:       sig.ToNodeID,
		NetworkID:      sig.NetworkID,
		Action:         models.SignalAction(sig.Action),
		TimeStamp:      sig.TimeStamp,
		InstanceID:     sig.InstanceID,
		RecoveryID:     sig.RecoveryID,
		Reason:         sig.Reason,
		KeyEpoch:       sig.KeyEpoch,
		ExpiryUnix:     sig.ExpiryUnix,
	}
	return publishPeerSignal(signal)
}

func handlePQCSignal(signal models.Signal) {
	m := pqc.GetManager()
	if m == nil {
		return
	}
	switch signal.Action {
	case models.PQCInvalidate, models.PQCRecoveryAck, models.PQCRecoveryCommit, models.PQCRecoveryStatus:
		m.HandleInvalidateSignal(pqc.InvalidateSignal{
			Action:         string(signal.Action),
			FromHostID:     signal.FromHostID,
			ToHostID:       signal.ToHostID,
			FromHostPubKey: signal.FromHostPubKey,
			ToHostPubKey:   signal.ToHostPubKey,
			FromNodeID:     signal.FromNodeID,
			ToNodeID:       signal.ToNodeID,
			NetworkID:      string(signal.NetworkID),
			InstanceID:     signal.InstanceID,
			RecoveryID:     signal.RecoveryID,
			Reason:         signal.Reason,
			KeyEpoch:       signal.KeyEpoch,
			ExpiryUnix:     signal.ExpiryUnix,
			TimeStamp:      signal.TimeStamp,
		})
	default:
		slog.Debug("pqc ignoring signal action", "action", signal.Action)
	}
}

func notifyPQCPeersUpdated() {
	m := pqc.GetManager()
	if m == nil {
		return
	}
	nc := config.Netclient()
	if nc == nil || !nc.EnablePQC {
		if nc != nil && !nc.EnablePQC {
			m.DisableAndClear(pqc.ReasonDisablePQC)
		}
		return
	}
	m.OnPeersUpdated()
}

func reapplyPQCAfterIfaceReset() {
	if m := pqc.GetManager(); m != nil {
		m.ReapplyInstalledPSKs()
	}
}

// used to satisfy imports if overlay helpers needed
var _ = net.IP(nil)
