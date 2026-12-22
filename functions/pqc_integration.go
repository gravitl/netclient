package functions

import (
	"context"
	"encoding/json"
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
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	pqcProcessInvalidateMu sync.Mutex
	pqcProcessInvalidated  bool
	pqcDaemonResetPending  bool
)

// initPQCManager ensures the process-level PQC singleton exists and is started.
// Safe to call on internal reinits — state is preserved.
func initPQCManager(ctx context.Context) {
	wireguard.SetPQCRemoteEnabledLookup(func(peerPubKey string) bool {
		return peerEnablePQCByPubKey()[peerPubKey]
	})
	m := pqc.InitManager(
		wireguard.PQCController{},
		publishPQCInvalidate,
		pqcPeerProvider,
		pqcActivityProvider,
	)
	m.PublishFrame = publishPQCFrame
	nc := config.Netclient()
	if nc == nil {
		slog.Debug("[pqc] init skipped: no netclient config")
		return
	}
	slog.Info("[pqc] init",
		"enable_pqc", nc.EnablePQC,
		"local_wg_pk", nc.PublicKey.String(),
		"host_peers", len(nc.HostPeers),
		"instance_id", m.InstanceID)
	if !nc.EnablePQC {
		slog.Debug("[pqc] init skipped: enable_pqc is false on local host")
		return
	}
	if iv := parseRotationInterval(); iv > 0 {
		m.RotationInterval = iv
	}
	slog.Debug("[pqc] starting manager", "rotation", m.RotationInterval)
	m.Start(ctx)
	m.OnPeersUpdated()
	maybeProcessStartInvalidation(m, nc)
	maybeDaemonResetInvalidation(m, nc)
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
	for _, p := range config.HostPeersSnapshot() {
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
	// Fill any peers missing from a partial PeerIDs cache. Use only the
	// in-memory peer-info cache so SetPeers can call this under wgMutex.
	missing := false
	for _, p := range config.HostPeersSnapshot() {
		if p.Remove {
			continue
		}
		if _, ok := out[p.PublicKey.String()]; !ok {
			missing = true
			break
		}
	}
	if !missing && len(out) > 0 {
		return out
	}
	info, ok := networking.CachedPeerInfo()
	if !ok {
		return out
	}
	for _, pm := range info.NetworkPeerIDs {
		for pub, ida := range pm {
			if _, exists := out[pub]; exists {
				continue
			}
			out[pub] = ida.EnablePQC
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
		slog.Debug("[pqc] process-start invalidation deferred: no peer host IDs yet")
		return
	}
	pqcProcessInvalidated = true
	slog.Debug("[pqc] process-start invalidation pass", "peers", len(peerHosts))
	m.OnProcessStartInvalidation(nc.ID.String(), peerHosts)
}

func maybeDaemonResetInvalidation(m *pqc.Manager, nc *config.Config) {
	if m == nil || nc == nil || !nc.EnablePQC {
		return
	}
	pqcProcessInvalidateMu.Lock()
	defer pqcProcessInvalidateMu.Unlock()
	if !pqcDaemonResetPending {
		return
	}
	peerHosts := peerHostIDsByPubKey()
	if len(peerHosts) == 0 {
		slog.Debug("[pqc] daemon-reset invalidation deferred: no peer host IDs yet")
		return
	}
	pqcDaemonResetPending = false
	slog.Debug("[pqc] daemon-reset invalidation pass", "peers", len(peerHosts))
	m.SendInvalidation(nc.ID.String(), peerHosts, pqc.ReasonDaemonReset)
}

func preparePQCDaemonReset() {
	pqcProcessInvalidateMu.Lock()
	pqcDaemonResetPending = true
	pqcProcessInvalidateMu.Unlock()
	if m := pqc.GetManager(); m != nil {
		slog.Debug("[pqc] daemon reset: manager stop")
		m.Stop()
		slog.Debug("[pqc] daemon reset: clearing PQC secrets")
		m.ResetForDaemonRestart()
		slog.Debug("[pqc] daemon reset: PQC secrets cleared")
	} else {
		slog.Debug("[pqc] daemon reset: no PQC manager")
	}
}

func pqcActivityProvider(peerPubKey string) pqc.PeerActivity {
	act := pqc.PeerActivity{}
	hs, err := wireguard.PQCController{}.HandshakeTime(peerPubKey)
	if err != nil {
		act.Offline = true
		return act
	}
	act.LastHandshake = hs
	act.LastAppRx = time.Time{}
	act.LastAppTx = time.Time{}
	if hs.IsZero() || time.Since(hs) >= 3*time.Minute {
		act.Offline = true
	}
	return act
}

func publishPQCInvalidate(sig pqc.InvalidateSignal) error {
	inner, err := json.Marshal(sig)
	if err != nil {
		return err
	}
	return publishWrappedPQCSignal(sig.ToHostPubKey, models.PQCInvalidate, inner)
}

func publishPQCFrame(peerPubKey string, frame pqc.Frame) error {
	raw, err := pqc.EncodeFrame(frame.Type, frame.Payload)
	if err != nil {
		return err
	}
	return publishWrappedPQCSignal(peerPubKey, models.PQCExchange, raw)
}

func publishWrappedPQCSignal(peerPubKey string, action models.SignalAction, inner []byte) error {
	nc := config.Netclient()
	server := config.GetServer(config.CurrServer)
	if nc == nil || server == nil {
		return nil
	}
	peerPub, err := localPeerPublicKey(peerPubKey)
	if err != nil {
		return err
	}
	wrapped, err := pqc.WrapSignalPayload(nc.PrivateKey[:], peerPub[:], nc.PublicKey.String(), peerPubKey, string(action), inner)
	if err != nil {
		return err
	}
	route, ok := peerRouteByPubKey(peerPubKey)
	if !ok {
		return fmt.Errorf("pqc: no local route for peer %s", peerPubKey)
	}
	fromNodeID, toNodeID, network := localAndPeerNodeIDs(route)
	signal := models.Signal{
		Server:         server.Name,
		FromHostPubKey: nc.PublicKey.String(),
		ToHostPubKey:   peerPubKey,
		FromHostID:     nc.ID.String(),
		ToHostID:       route.HostID,
		FromNodeID:     fromNodeID,
		ToNodeID:       toNodeID,
		NetworkID:      network,
		Action:         action,
		TimeStamp:      time.Now().Unix(),
		Payload:        wrapped,
	}
	return publishPeerSignal(signal)
}

func handlePQCSignal(signal models.Signal) {
	m := pqc.GetManager()
	if m == nil {
		return
	}
	nc := config.Netclient()
	if nc == nil || !nc.EnablePQC {
		return
	}
	if signal.ToHostPubKey != "" && signal.ToHostPubKey != nc.PublicKey.String() {
		slog.Debug("pqc ignoring signal for different recipient", "to", signal.ToHostPubKey)
		return
	}
	if signal.ToHostID != "" && signal.ToHostID != nc.ID.String() {
		slog.Debug("pqc ignoring signal for different host id", "to_host", signal.ToHostID)
		return
	}
	if !isKnownLocalPeer(signal.FromHostPubKey) {
		slog.Debug("pqc ignoring signal from unknown peer", "from", signal.FromHostPubKey)
		return
	}
	if !peerEnablePQCByPubKey()[signal.FromHostPubKey] {
		slog.Debug("pqc ignoring signal from non-PQC peer", "from", signal.FromHostPubKey)
		return
	}
	if signal.Payload == "" {
		slog.Debug("pqc ignoring cleartext signal", "action", signal.Action)
		return
	}
	peerPub, err := localPeerPublicKey(signal.FromHostPubKey)
	if err != nil {
		slog.Debug("pqc ignoring signal: peer key lookup failed", "from", signal.FromHostPubKey, "err", err)
		return
	}
	inner, err := pqc.UnwrapSignalPayload(nc.PrivateKey[:], peerPub[:], signal.FromHostPubKey, nc.PublicKey.String(), string(signal.Action), signal.Payload)
	if err != nil {
		slog.Debug("pqc ignoring signal: unwrap failed", "from", signal.FromHostPubKey, "err", err)
		return
	}
	switch signal.Action {
	case models.PQCInvalidate:
		var sig pqc.InvalidateSignal
		if err := json.Unmarshal(inner, &sig); err != nil {
			slog.Debug("pqc ignoring invalidate: bad inner payload", "err", err)
			return
		}
		sig.FromHostPubKey = signal.FromHostPubKey
		sig.ToHostPubKey = nc.PublicKey.String()
		sig.FromHostID = signal.FromHostID
		sig.ToHostID = signal.ToHostID
		m.HandleInvalidateSignal(sig)
	case models.PQCExchange:
		frame, _, err := pqc.DecodeFrame(inner)
		if err != nil {
			slog.Debug("pqc ignoring exchange: bad frame", "err", err)
			return
		}
		m.HandleSignalFrame(signal.FromHostPubKey, frame)
	default:
		slog.Debug("pqc ignoring signal action", "action", signal.Action)
	}
}

func notifyPQCPeersUpdated() {
	m := pqc.GetManager()
	if m == nil {
		slog.Debug("[pqc] peers updated ignored: manager not initialized")
		return
	}
	nc := config.Netclient()
	if nc == nil || !nc.EnablePQC {
		if nc != nil && !nc.EnablePQC {
			slog.Debug("[pqc] peers updated: enable_pqc false, clearing")
			m.DisableAndClear(pqc.ReasonDisablePQC)
		}
		return
	}
	slog.Debug("[pqc] peers updated: scheduling negotiation", "host_peers", len(nc.HostPeers))
	m.OnPeersUpdated()
	maybeProcessStartInvalidation(m, nc)
	maybeDaemonResetInvalidation(m, nc)
}

func reapplyPQCAfterIfaceReset() {
	if m := pqc.GetManager(); m != nil {
		slog.Info("[pqc] reapplying installed PSKs after iface reset")
		m.ReapplyInstalledPSKs()
	}
}

func isKnownLocalPeer(peerKey string) bool {
	if peerKey == "" {
		return false
	}
	for _, p := range config.HostPeersSnapshot() {
		if !p.Remove && p.PublicKey.String() == peerKey {
			return true
		}
	}
	_, ok := proxyuplink.CachedPeerIDs()[peerKey]
	return ok
}

func localPeerPublicKey(peerKey string) ([32]byte, error) {
	var zero [32]byte
	for _, p := range config.HostPeersSnapshot() {
		if p.PublicKey.String() == peerKey {
			return p.PublicKey, nil
		}
	}
	if _, ok := proxyuplink.CachedPeerIDs()[peerKey]; ok {
		pk, err := wgtypes.ParseKey(peerKey)
		if err != nil {
			return zero, err
		}
		return pk, nil
	}
	return zero, fmt.Errorf("peer %s not in local peer table", peerKey)
}

func peerRouteByPubKey(peerKey string) (models.IDandAddr, bool) {
	if ida, ok := proxyuplink.CachedPeerIDs()[peerKey]; ok {
		return ida, ida.HostID != "" && ida.ID != ""
	}
	info, err := networking.GetPeerInfo()
	if err != nil {
		return models.IDandAddr{}, false
	}
	for _, pm := range info.NetworkPeerIDs {
		if ida, ok := pm[peerKey]; ok {
			return ida, ida.HostID != "" && ida.ID != ""
		}
	}
	return models.IDandAddr{}, false
}

func localAndPeerNodeIDs(route models.IDandAddr) (fromNodeID, toNodeID, network string) {
	toNodeID = route.ID
	network = route.Network
	for _, n := range config.GetNodes() {
		if network == "" || n.Network == network {
			return n.ID.String(), toNodeID, network
		}
	}
	return "", toNodeID, network
}

// used to satisfy imports if overlay helpers needed
var _ = net.IP(nil)
