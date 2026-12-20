package functions

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/internal/proxyuplink"
	"github.com/gravitl/netclient/networking"
	"github.com/gravitl/netclient/pqc"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

var (
	pqcProcessInvalidateMu sync.Mutex
	pqcProcessInvalidated  bool
)

// initPQCManager ensures the process-level PQC singleton exists and is started.
// Safe to call on internal reinits — state is preserved.
func initPQCManager(ctx context.Context) {
	m := pqc.InitManager(
		wireguard.PQCController{},
		publishPQCInvalidate,
		pqcPeerProvider,
		pqcActivityProvider,
	)
	nc := config.Netclient()
	if nc == nil {
		fmt.Printf("[pqc] init skipped: no netclient config\n")
		return
	}
	fmt.Printf("[pqc] init enable_pqc=%v local_wg_pk=%s host_peers=%d instance_id=%s\n",
		nc.EnablePQC, nc.PublicKey.String(), len(nc.HostPeers), m.InstanceID)
	slog.Info("[pqc] init",
		"enable_pqc", nc.EnablePQC,
		"local_wg_pk", nc.PublicKey.String(),
		"host_peers", len(nc.HostPeers),
		"instance_id", m.InstanceID)
	if !nc.EnablePQC {
		fmt.Printf("[pqc] init skipped: enable_pqc is false on local host\n")
		return
	}
	if iv := parseRotationInterval(); iv > 0 {
		m.RotationInterval = iv
	}
	fmt.Printf("[pqc] starting manager rotation=%s\n", m.RotationInterval)
	m.Start(ctx)
	m.OnPeersUpdated()
	maybeProcessStartInvalidation(m, nc)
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
	pqEnabled := peerEnablePQCByPubKey()
	for _, p := range nc.HostPeers {
		ap := pqc.PeerFromWGConfig(p)
		ap.EnablePQC = pqEnabled[p.PublicKey.String()]
		peers = append(peers, ap)
	}
	return localWGPK, peers, metricsPort, enabled
}

// peerEnablePQCByPubKey returns which peer WireGuard public keys have EnablePQC
// on the remote host. Prefer PeerIDs from the latest peer update / pull; fall
// back to the peer-info API cache.
func peerEnablePQCByPubKey() map[string]bool {
	out := make(map[string]bool)
	for pub, ida := range proxyuplink.CachedPeerIDs() {
		out[pub] = ida.EnablePQC
	}
	if len(out) > 0 {
		return out
	}
	info, err := networking.GetPeerInfo()
	if err != nil {
		return out
	}
	for _, pm := range info.NetworkPeerIDs {
		for pub, ida := range pm {
			if ida.EnablePQC {
				out[pub] = true
			} else if _, exists := out[pub]; !exists {
				out[pub] = false
			}
		}
	}
	return out
}

func peerHostIDsByPubKey() map[string]string {
	out := make(map[string]string)
	for pub, ida := range proxyuplink.CachedPeerIDs() {
		if ida.HostID != "" {
			out[pub] = ida.HostID
		}
	}
	if len(out) > 0 {
		return out
	}
	info, err := networking.GetPeerInfo()
	if err != nil {
		return out
	}
	for _, pm := range info.NetworkPeerIDs {
		for pub, ida := range pm {
			if ida.HostID == "" {
				continue
			}
			if _, exists := out[pub]; !exists {
				out[pub] = ida.HostID
			}
		}
	}
	return out
}

func maybeProcessStartInvalidation(m *pqc.Manager, nc *config.Config) {
	if m == nil || nc == nil || !nc.EnablePQC {
		return
	}
	pqcProcessInvalidateMu.Lock()
	defer pqcProcessInvalidateMu.Unlock()
	if pqcProcessInvalidated {
		return
	}
	peerHosts := peerHostIDsByPubKey()
	if len(peerHosts) == 0 {
		fmt.Printf("[pqc] process-start invalidation deferred: no peer host IDs yet\n")
		return
	}
	pqcProcessInvalidated = true
	fmt.Printf("[pqc] process-start invalidation pass peers=%d\n", len(peerHosts))
	m.OnProcessStartInvalidation(nc.ID.String(), peerHosts)
}

func pqcActivityProvider(peerPubKey string) pqc.PeerActivity {
	act := pqc.PeerActivity{}
	hs, err := wireguard.PQCController{}.HandshakeTime(peerPubKey)
	if err != nil {
		act.Offline = true
		return act
	}
	act.LastHandshake = hs
	// App counters not wired yet; IsIdle falls back to LastHandshake.
	act.LastAppRx = time.Time{}
	act.LastAppTx = time.Time{}
	if hs.IsZero() || time.Since(hs) >= 3*time.Minute {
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
	nc := config.Netclient()
	if nc == nil {
		return
	}
	if signal.ToHostPubKey != "" && signal.ToHostPubKey != nc.PublicKey.String() {
		slog.Info("pqc ignoring signal for different recipient", "to", signal.ToHostPubKey)
		return
	}
	if signal.ToHostID != "" && signal.ToHostID != nc.ID.String() {
		slog.Info("pqc ignoring signal for different host id", "to_host", signal.ToHostID)
		return
	}
	if !isPeerExist(signal.FromHostPubKey) {
		slog.Info("pqc ignoring signal from unknown peer", "from", signal.FromHostPubKey)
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
		fmt.Printf("[pqc] peers updated ignored: manager not initialized\n")
		return
	}
	nc := config.Netclient()
	if nc == nil || !nc.EnablePQC {
		if nc != nil && !nc.EnablePQC {
			fmt.Printf("[pqc] peers updated: enable_pqc false, clearing\n")
			m.DisableAndClear(pqc.ReasonDisablePQC)
		}
		return
	}
	fmt.Printf("[pqc] peers updated: scheduling negotiation host_peers=%d\n", len(nc.HostPeers))
	m.OnPeersUpdated()
	maybeProcessStartInvalidation(m, nc)
}

func reapplyPQCAfterIfaceReset() {
	if m := pqc.GetManager(); m != nil {
		slog.Info("[pqc] reapplying installed PSKs after iface reset")
		m.ReapplyInstalledPSKs()
	}
}

// used to satisfy imports if overlay helpers needed
var _ = net.IP(nil)
