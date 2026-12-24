package functions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/metrics"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/networking"
	"github.com/gravitl/netclient/posture"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	nmncutils "github.com/gravitl/netmaker/netclient/ncutils"
	"github.com/gravitl/netmaker/schema"
	"github.com/gravitl/netmaker/scope"
	"github.com/gravitl/netmaker/utils"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// buildHostUpdatePayload returns the payload to JSON-encode for either the
// HTTP fallback PUT or the MQTT publish path.
func buildHostUpdatePayload(hu models.HostUpdate) models.HostUpdate {
	posture.ApplyIdentity(&hu.Host)
	syncHostIdentityToConfig(hu.Host)
	return hu
}

// syncHostIdentityToConfig mirrors freshly collected identity into netclient.json.
func syncHostIdentityToConfig(host schema.Host) {
	hostCfg := config.Netclient()
	if hostCfg == nil {
		return
	}
	updated := *hostCfg
	changed := false
	if host.EntraDeviceID != "" && updated.EntraDeviceID != host.EntraDeviceID {
		updated.EntraDeviceID = host.EntraDeviceID
		changed = true
	}
	if host.SerialNumber != "" && updated.SerialNumber != host.SerialNumber {
		updated.SerialNumber = host.SerialNumber
		changed = true
	}
	if host.HardwareUUID != "" && updated.HardwareUUID != host.HardwareUUID {
		updated.HardwareUUID = host.HardwareUUID
		changed = true
	}
	if !changed {
		return
	}
	config.UpdateNetclient(updated)
	if err := config.WriteNetclientConfig(); err != nil {
		slog.Warn("failed to persist host identity to config", "error", err)
	}
}

const (
	// ACK - acknowledgement signal for MQ
	ACK = 1
	// DONE - done signal for MQ
	DONE = 2
	// CheckInInterval - interval in minutes for mq checkins
	CheckInInterval = 1
)

// metricTicker - metrics collection interval in minutes
var metricTicker = time.NewTicker(time.Minute * time.Duration(15))
var ipTicker = time.NewTicker(time.Second * time.Duration(15))

// Checkin  -- go routine that checks for public or local ip changes, publishes changes
//
//	if there are no updates, simply "pings" the server as a checkin
func Checkin(ctx context.Context, wg *sync.WaitGroup) {
	logger.Log(2, "starting checkin goroutine")
	defer wg.Done()
	ticker := time.NewTicker(time.Minute * CheckInInterval)
	defer ticker.Stop()
	checkinTicker := time.NewTicker(time.Minute * 2)
	defer checkinTicker.Stop()
	server := config.GetServer(config.CurrServer)
	metricTickerIntervalMin := 15
	ipTickerIntervalSec := 15
	if server != nil {
		i, err := strconv.Atoi(server.MetricInterval)
		if err == nil && i > 0 {
			metricTickerIntervalMin = i
		}

		if server.IPDetectionInterval > 0 {
			ipTickerIntervalSec = server.IPDetectionInterval
		}
	}

	metricTicker = time.NewTicker(time.Minute * time.Duration(metricTickerIntervalMin))
	defer metricTicker.Stop()

	ipTicker = time.NewTicker(time.Second * time.Duration(ipTickerIntervalSec))
	defer ipTicker.Stop()
	err := hostServerUpdate(models.HostUpdate{Action: models.UpdateHost})
	if err != nil {
		logger.Log(0, "could not publish endpoint change", err.Error())
		HandleHostTenantAuthFailure(err)
	}
	for {
		select {
		case <-ctx.Done():
			logger.Log(0, "checkin routine closed")
			return
		case <-metricTicker.C:
			if config.CurrServer == "" {
				continue
			}
			go callPublishMetrics(true)
		case <-checkinTicker.C:
			if config.CurrServer == "" {
				continue
			}
			hostServerUpdate(models.HostUpdate{Action: models.CheckIn})
		case <-ticker.C:
			if config.CurrServer == "" {
				continue
			}
			if err := UpdateHostSettings(true); err != nil {
				slog.Warn("failed to update host settings", err.Error())
				_ = HandleHostTenantAuthFailure(err)
			}
		case <-ipTicker.C:
			// Detect underlay IP changes via STUN on an ephemeral port. Do not STUN on
			// ListenPort here — WireGuard already owns it, so binding would fail.
			// Public listen port is only discovered at iface create (startGoRoutines).
			if shouldSkipPublicIPDetection() {
				continue
			}
			ip4, _, _ := probePublicIP(4, 0)
			ip6, _, _ := probePublicIP(6, 0)
			// A single failed probe must not look like a lost endpoint (it would
			// clear it and HardRestart). Retry before accepting nil.
			retry := func(proto int) net.IP { return reprobeIfLost(ctx, proto, nil, true) }
			ip4, found4 := settlePublicIP(4, config.HostPublicIP, ip4, hasUplinkAddr, retry)
			ip6, found6 := settlePublicIP(6, config.HostPublicIP6, ip6, hasUplinkAddr, retry)
			if ctx.Err() != nil {
				return
			}
			if !found4 && !found6 {
				continue
			}
			// Re-check: exit can be selected / routes installed while STUN is in
			// flight — the reply then reports the exit's public IP, not ours.
			if shouldSkipPublicIPDetection() {
				logger.Log(0, fmt.Sprintf(
					"discarding STUN result; exit wanted or routing active mid-detection (ipv4=%v ipv6=%v)", ip4, ip6))
				continue
			}
			// Exit peer underlay endpoint must never become this host's endpoint.
			if stunMatchesHostPeerEndpoint(ip4) || stunMatchesHostPeerEndpoint(ip6) {
				logger.Log(0, fmt.Sprintf(
					"discarding STUN result; matches a peer endpoint (ipv4=%v ipv6=%v)", ip4, ip6))
				continue
			}
			ipv4Changed := false
			ipv6Changed := false
			ipv6PrefixChanged := false
			prevIP4 := cloneIP(config.HostPublicIP)
			prevIP6 := cloneIP(config.HostPublicIP6)
			var prevEp4, prevEp6 net.IP
			if nc := config.Netclient(); nc != nil {
				prevEp4 = cloneIP(nc.EndpointIP)
				prevEp6 = cloneIP(nc.EndpointIPv6)
			}
			if ip4 != nil && ip4.To4() != nil && !ip4.IsUnspecified() && !config.HostPublicIP.Equal(ip4) {
				slog.Debug("IP CHECKIN 1", "ipv4", ip4, "HostPublicIP", config.HostPublicIP)
				config.HostPublicIP = ip4
				ipv4Changed = true
			} else if ip4 == nil && config.HostPublicIP != nil {
				slog.Debug("IP CHECKIN 2", "ipv4", ip4, "HostPublicIP", config.HostPublicIP)
				config.HostPublicIP = nil
				ipv4Changed = true
			}

			if ip6 != nil && ip6.To4() == nil && !ip6.IsUnspecified() && !config.HostPublicIP6.Equal(ip6) {
				slog.Debug("IP CHECKIN 1", "ipv6", ip6, "HostPublicIP6", config.HostPublicIP6)
				ipv6PrefixChanged = !ipv6SameNetworkPrefix(prevIP6, ip6)
				config.HostPublicIP6 = ip6
				ipv6Changed = true
			} else if ip6 == nil && config.HostPublicIP6 != nil {
				slog.Debug("IP CHECKIN 2", "ipv6", ip6, "HostPublicIP6", config.HostPublicIP6)
				config.HostPublicIP6 = nil
				ipv6Changed = true
				ipv6PrefixChanged = true // lost IPv6 entirely
			}
			if !ipv4Changed && !ipv6Changed {
				continue
			}
			// Do not publish if exit became wanted after adopt — otherwise the
			// server learns the exit's public IP as this host's endpoint.
			if shouldSkipPublicIPDetection() {
				restorePublicIPProbe(prevIP4, prevIP6, prevEp4, prevEp6)
				logger.Log(0, "discarding public IP change; exit wanted or routing active before publish")
				continue
			}
			// Always publish endpoint updates. HardRestart only for underlay
			// network changes: IPv4 change, or IPv6 /64 prefix change. Same-/64
			// IPv6 flips are privacy/temporary address rotation — publish only.
			updErr := publishHostSettings(true)
			if updErr != nil {
				slog.Warn("failed to update host settings", updErr.Error())
				// Tenant/auth dead: ForceLogout (Desktop) and do not HardRestart —
				// restart loops with empty wg while publish keeps failing.
				if HandleHostTenantAuthFailure(updErr) {
					restorePublicIPProbe(prevIP4, prevIP6, prevEp4, prevEp6)
					continue
				}
			}
			if ipv6Changed {
				if ip6 != nil && ip6.To4() == nil {
					if ipv6PrefixChanged {
						logger.Log(0, "IPv6 network prefix changed: ", ip6.String())
					} else {
						logger.Log(0, "IPv6 privacy address rotated (same /64): ", ip6.String())
					}
				} else {
					logger.Log(0, "IPv6 endpoint cleared")
				}
			}
			if ipv4Changed || ipv6PrefixChanged {
				// Exit intent can appear after publish; never HardRestart for a
				// STUN flip while exit is wanted. Roll back local endpoint state
				// (server may already have the publish — next healthy check-in
				// republishes underlay once exit is cleared).
				if shouldSkipPublicIPDetection() {
					restorePublicIPProbe(prevIP4, prevIP6, prevEp4, prevEp6)
					continue
				}
				logger.Log(0, "restarting netclient due to network change...")
				if ipv4Changed {
					if ip4 != nil {
						logger.Log(0, "new IPv4 detected: ", ip4.String())
					} else {
						logger.Log(0, "IPv4 endpoint cleared")
					}
				}
				hardRestart()
			}

		}

	}
}

const (
	ipReprobeAttempts = 3
	ipReprobeDelay    = 2 * time.Second
)

// Replaced in tests of the public IP check in Checkin.
var (
	probePublicIP       = holePunchWgPort
	hasUplinkAddr       = ncutils.HasUplinkAddr
	publishHostSettings = UpdateHostSettings
	hardRestart         = daemon.HardRestart
)

func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	return append(net.IP(nil), ip...)
}

// restorePublicIPProbe rolls back HostPublicIP and EndpointIP after an aborted
// STUN adopt (exit wanted mid-path, or tenant/auth failure after UpdateHostSettings).
func restorePublicIPProbe(prevIP4, prevIP6, prevEp4, prevEp6 net.IP) {
	config.HostPublicIP = prevIP4
	config.HostPublicIP6 = prevIP6
	nc := config.Netclient()
	if nc == nil {
		return
	}
	epChanged := !ipEqualOrBothNil(nc.EndpointIP, prevEp4) || !ipEqualOrBothNil(nc.EndpointIPv6, prevEp6)
	nc.EndpointIP = prevEp4
	nc.EndpointIPv6 = prevEp6
	if epChanged {
		if err := config.WriteNetclientConfig(); err != nil {
			slog.Warn("failed to persist endpoint rollback after aborted IP probe", "error", err)
		}
	}
}

func ipEqualOrBothNil(a, b net.IP) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return a.Equal(b)
}

// shouldSkipPublicIPDetection suppresses STUN while exit routing is installed,
// Desktop still wants an exit (CurrGw may be empty after HardRestart), or the
// peer list still carries a default-route exit peer. Otherwise STUN reports the
// exit's public IP and HardRestart flaps underlay ↔ exit forever.
func shouldSkipPublicIPDetection() bool {
	nc := config.Netclient()
	if nc == nil || nc.IsStatic {
		return true
	}
	if wireguard.IGWRoutingActive() || callDesktopWantsIGW() || hostPeerHasDefaultRoute() {
		return true
	}
	return isRelayedOnSingleNetwork()
}

// peerHasDefaultRoute reports 0.0.0.0/0 or ::/0 in the peer's AllowedIPs.
func peerHasDefaultRoute(p wgtypes.PeerConfig) bool {
	for _, aip := range p.AllowedIPs {
		ones, bits := aip.Mask.Size()
		if ones == 0 && (bits == 32 || bits == 128) {
			return true
		}
	}
	return false
}

// hostPeerHasDefaultRoute reports a peer with 0.0.0.0/0 or ::/0 AllowedIPs —
// the server-advertised internet gateway, even before CurrGwNmIP is set.
func hostPeerHasDefaultRoute() bool {
	for _, p := range config.HostPeersSnapshot() {
		if peerHasDefaultRoute(p) {
			return true
		}
	}
	return false
}

// stunMatchesHostPeerEndpoint is true when STUN returned an internet-exit
// peer's underlay endpoint. Ordinary peers behind the same NAT can share the
// host's public IP; matching those would discard a valid STUN result.
func stunMatchesHostPeerEndpoint(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() {
		return false
	}
	for _, p := range config.HostPeersSnapshot() {
		if !peerHasDefaultRoute(p) {
			continue
		}
		if p.Endpoint == nil || p.Endpoint.IP == nil {
			continue
		}
		if p.Endpoint.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// reprobeIfLost retries the public IP probe when it returned nil although an
// address was previously known, so a transient probe failure is not treated as
// the endpoint being lost. Returns the first non-nil result, else nil.
func reprobeIfLost(ctx context.Context, proto int, ip net.IP, hadPrev bool) net.IP {
	if ip != nil || !hadPrev {
		return ip
	}
	for i := 1; i <= ipReprobeAttempts; i++ {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(ipReprobeDelay):
		}
		if shouldSkipPublicIPDetection() {
			return nil
		}
		if retry, _, _ := probePublicIP(proto, 0); retry != nil {
			logger.Log(0, fmt.Sprintf("ipv%d probe recovered on retry %d", proto, i))
			return retry
		}
	}
	return nil
}

// hostUpdateWithServer - used to send host updates to server via restful api.
// timeout > 0 is a single attempt; logout and disconnect pass it so a dead
// control-plane path cannot block the user on the default retry budget.
func hostUpdateWithServer(server *config.Server, hu models.HostUpdate) error {
	return hostUpdateWithServerTimeout(server, hu, 0)
}

func hostUpdateWithServerTimeout(server *config.Server, hu models.HostUpdate, timeout time.Duration) error {
	host := config.Netclient()
	if host == nil {
		return fmt.Errorf("no configured host found")
	}
	var token string
	var err error
	// Timed path (logout/disconnect): split auth vs PUT so a 5–10s publish
	// shows which step stalled. Untimed path (check-in) stays quiet.
	timed := timeout > 0
	authStart := time.Now()
	if timed {
		token, err = auth.AuthenticateOnce(server, host, timeout)
	} else {
		token, err = auth.Authenticate(server, host)
	}
	if timed {
		logger.Log(0, fmt.Sprintf("host update auth took %s (budget=%s err=%v)",
			time.Since(authStart).Round(time.Millisecond), timeout, err != nil))
	}
	if err != nil {
		return err
	}
	hu.Host = host.Host
	hu.MLKEMCiphertext = hybridCiphertextFor(server, hu.Action)

	url := fmt.Sprintf("https://%s/api/v1/fallback/host/%s", server.API, host.ID.String())
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	auth.ApplyAPIHeaders(headers, token, host)
	headers.Set(scope.HeaderTenantID, host.TenantID)
	payload := buildHostUpdatePayload(hu)
	putStart := time.Now()
	var response *bytes.Buffer
	if timed {
		response, err = ncutils.SendRequestOnce(http.MethodPut, url, headers, payload, timeout)
	} else {
		response, err = ncutils.SendRequest(http.MethodPut, url, headers, payload)
	}
	if timed {
		logger.Log(0, fmt.Sprintf("host update put took %s (budget=%s err=%v)",
			time.Since(putStart).Round(time.Millisecond), timeout, err != nil))
	}
	if err != nil {
		if denyErr := auth.AsMDMDenied(err); errors.Is(denyErr, auth.ErrMDMDenied) {
			logMDMDenialOnce()
			return denyErr
		}
		return err
	}
	if len(hu.MLKEMCiphertext) > 0 {
		if !serverStoredCiphertext(response, hu.MLKEMCiphertext) {
			slog.Debug("server did not confirm it stored the hybrid traffic key", "server", server.Name)
		} else if err := config.ConfirmHybridSecret(server.Name, hu.MLKEMCiphertext); err != nil {
			slog.Warn("failed to save hybrid traffic key state", "server", server.Name, "error", err)
		}
	}
	return nil
}

// mdmDenialOnce throttles MDM denial messaging so each check-in cycle does
// not spam the user. The message is re-emitted at most every 10 minutes.
var (
	mdmDenialMu       sync.Mutex
	mdmDenialLastShow time.Time
)

func logMDMDenialOnce() {
	mdmDenialMu.Lock()
	defer mdmDenialMu.Unlock()
	if time.Since(mdmDenialLastShow) < 10*time.Minute {
		return
	}
	mdmDenialLastShow = time.Now()
	slog.Warn(MDMDeniedMessage)
}

// hostServerUpdate - used to send host updates to server via restful api
func hostServerUpdate(hu models.HostUpdate) error {
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return errors.New("server config not found")
	}

	return hostUpdateWithServer(server, hu)
}

func checkin() {
	if err := hostServerUpdate(models.HostUpdate{Action: models.CheckIn}); err != nil {
		HandleHostTenantAuthFailure(err)
	}
}

// PublishNodeUpdate -- pushes node to broker
func PublishNodeUpdate(node *config.Node) error {
	return publishNodeUpdate(node, 0)
}

// PublishNodeUpdateOnce pushes a node update with one short attempt.
// Interactive disconnect uses this; a failure is logged and ignored by the
// caller so local teardown still finishes.
func PublishNodeUpdateOnce(node *config.Node, timeout time.Duration) error {
	return publishNodeUpdate(node, timeout)
}

func publishNodeUpdate(node *config.Node, timeout time.Duration) error {
	hu := models.HostUpdate{
		Action: models.UpdateNode,
		Node:   models.Node{CommonNode: node.CommonNode},
	}
	var err error
	if timeout > 0 {
		logger.Log(0, "network:", node.Network,
			fmt.Sprintf("publishing node update (budget=%s connected=%v)",
				timeout, node.Connected))
		server := config.GetServer(config.CurrServer)
		if server == nil {
			err = errors.New("server config not found")
		} else {
			err = hostUpdateWithServerTimeout(server, hu, timeout)
		}
	} else {
		err = hostServerUpdate(hu)
	}
	if err != nil {
		logger.Log(0, "network:", node.Network, "node update was not published:", err.Error())
		return nil
	}
	logger.Log(0, "network:", node.Network, "sent a node update to server for node", config.Netclient().Name, ", ", node.ID.String())
	return nil
}

// publishPeerSignal - publishes peer signal
func publishPeerSignal(signal models.Signal) error {
	hostServerUpdate(models.HostUpdate{
		Action: models.SignalHost,
		Signal: signal,
	})
	return nil
}

// PublishHostUpdate - publishes host updates to server
func PublishHostUpdate(server string, hostAction models.HostMqAction) error {
	hostCfg := config.Netclient()
	hostUpdate := models.HostUpdate{
		Action: hostAction,
		Host:   hostCfg.Host,
	}
	data, err := json.Marshal(buildHostUpdatePayload(hostUpdate))
	if err != nil {
		return err
	}
	if err = publish(server, fmt.Sprintf("host/serverupdate/%s/%s", server, hostCfg.ID.String()), data, 1); err != nil {
		return err
	}
	return nil
}

func callPublishMetrics(fallback bool) {
	server := config.GetServer(config.CurrServer)
	if server == nil {
		slog.Warn("server config is nil")
		return
	}

	if server.IsPro {
		response, err := networking.GetPeerInfo()
		if err != nil {
			return
		}
		serverNodes := config.GetNodes()
		for _, node := range serverNodes {
			node := node
			if node.Connected {
				slog.Debug("collecting metrics for", "network", node.Network)
				metricsPort := server.MetricsPort
				if metricsPort == 0 {
					metricsPort = 51821
				}
				if _, ok := response.NetworkPeerIDs[schema.NetworkID(node.Network)]; !ok {
					continue
				}
				go publishMetrics(&node, metricsPort, response.NetworkPeerIDs[schema.NetworkID(node.Network)], fallback)
			}
		}
	}
}

// publishMetrics - publishes the metrics of a given nodecfg
func publishMetrics(node *config.Node, metricPort int, peerInfo models.PeerMap, fallback bool) {

	metrics, err := metrics.Collect(node.Network, peerInfo, metricPort)
	if err != nil {
		logger.Log(0, "failed metric collection for node", config.Netclient().Name, err.Error())
		return
	}
	metrics.Network = node.Network
	metrics.NodeName = config.Netclient().Name
	metrics.NodeID = node.ID.String()
	data, err := json.Marshal(metrics)
	if err != nil {
		logger.Log(0, "something went wrong when marshalling metrics data for node", config.Netclient().Name, err.Error())
		return
	}
	if fallback {
		hostServerUpdate(models.HostUpdate{Action: models.UpdateMetrics, Node: models.Node{
			CommonNode: node.CommonNode,
		}, NewMetrics: *metrics})
		return
	}
	if err = publish(node.Server, fmt.Sprintf("metrics/%s/%s", node.Server, node.ID), data, 1); err != nil {
		logger.Log(0, "error occurred during publishing of metrics on node", config.Netclient().Name, err.Error())

	}

}

func publish(serverName, dest string, msg []byte, qos byte) error {
	// setup the keys
	server := config.GetServer(serverName)
	if server == nil {
		return errors.New("server config is nil")
	}
	serverPubKey, err := ncutils.ConvertBytesToKey(server.TrafficKey)
	if err != nil {
		return err
	}
	privateKey, err := ncutils.ConvertBytesToKey(config.Netclient().TrafficKeyPrivate)
	if err != nil {
		return err
	}
	var encrypted []byte
	if usesHybridTrafficKey(server) {
		key, keyErr := deriveHybridTrafficKey(server, nmncutils.HybridHostToServer)
		if keyErr != nil {
			return keyErr
		}
		encrypted, err = nmncutils.BoxSealWithKey(msg, key)
	} else {
		encrypted, err = Chunk(msg, serverPubKey, privateKey)
	}
	if err != nil {
		return err
	}
	if Mqclient == nil || !Mqclient.IsConnectionOpen() {
		return errors.New("cannot publish ... Mqclient not connected")
	}
	if token := Mqclient.Publish(dest, qos, false, encrypted); !token.WaitTimeout(30*time.Second) || token.Error() != nil {
		logger.Log(0, "could not connect to broker at "+serverName)
		var err error
		if token.Error() == nil {
			err = errors.New("connection timeout")
		} else {
			err = token.Error()
		}
		slog.Error("could not connect to broker at", "server", serverName, "error", err)
		if err != nil {
			return err
		}
	}
	return nil
}

// UpdateHostSettings - checks local host settings, if different, mod config and publish
func UpdateHostSettings(fallback bool) error {
	_ = config.ReadNodeConfig()
	_ = config.ReadServerConf()
	logger.Log(3, "checkin with server(s)")
	var (
		err                error
		publishMsg         bool
		restartDaemon      bool
		endpointHasChanged bool
	)

	server := config.GetServer(config.CurrServer)
	if server == nil {
		return errors.New("server config is nil")
	}
	if !config.Netclient().IsStatic {
		if config.HostPublicIP != nil && !config.HostPublicIP.IsUnspecified() {
			if !config.Netclient().EndpointIP.Equal(config.HostPublicIP) {
				logger.Log(0, "endpoint has changed from", config.Netclient().EndpointIP.String(), "to", config.HostPublicIP.String())
				config.Netclient().EndpointIP = config.HostPublicIP
				publishMsg = true
				endpointHasChanged = true
			}
		} else {
			if config.Netclient().EndpointIP != nil {
				config.Netclient().EndpointIP = nil
				publishMsg = true
				endpointHasChanged = true
			}
		}
	}

	if !config.Netclient().IsStatic {
		if config.HostPublicIP6 != nil && config.HostPublicIP6.To4() != nil {
			// IPv4 was stored as endpoint6 when the family check used To16().
			config.HostPublicIP6 = nil
		}
		if config.HostPublicIP6 != nil && config.HostPublicIP6.To4() == nil && !config.HostPublicIP6.IsUnspecified() {
			if !config.Netclient().EndpointIPv6.Equal(config.HostPublicIP6) {
				logger.Log(0, "endpoint6 has changed from", config.Netclient().EndpointIPv6.String(), "to", config.HostPublicIP6.String())
				config.Netclient().EndpointIPv6 = config.HostPublicIP6
				publishMsg = true
				endpointHasChanged = true
			}
		} else {
			if config.Netclient().EndpointIPv6 != nil {
				config.Netclient().EndpointIPv6 = nil
				publishMsg = true
				endpointHasChanged = true
			}
		}
	}

	if config.WgPublicListenPort != 0 && config.Netclient().WgPublicListenPort != config.WgPublicListenPort {
		if !config.Netclient().IsStaticPort {
			config.Netclient().WgPublicListenPort = config.WgPublicListenPort
		} else {
			config.Netclient().WgPublicListenPort = config.Netclient().ListenPort
		}
		publishMsg = true
	}

	if config.HostNatType != "" && config.Netclient().NatType != config.HostNatType {
		config.Netclient().NatType = config.HostNatType
		publishMsg = true
	}

	ip, err := ncutils.GetInterfaces()
	if err != nil {
		logger.Log(0, "failed to retrieve local interfaces during check-in", err.Error())
	} else {
		if ip != nil {
			if len(ip) != len(config.Netclient().Interfaces) {
				config.Netclient().Interfaces = ip
				publishMsg = true
			}
		}
	}
	defaultInterface, err := getDefaultInterface()
	if err != nil {
		logger.Log(0, "default gateway not found", err.Error())
	} else {
		if defaultInterface != config.Netclient().DefaultInterface &&
			defaultInterface != ncutils.GetInterfaceName() {
			publishMsg = true
			config.Netclient().DefaultInterface = defaultInterface
			logger.Log(0, "default interface has changed to", defaultInterface)
		}
	}
	if config.FirewallHasChanged() {
		config.SetFirewall()
		publishMsg = true
	}
	// Skip geo while exit routing is up — GetGeoInfo egresses through the exit
	// and would overwrite this host's location with the exit node's.
	if !wireguard.IGWRoutingActive() &&
		(config.Netclient().Location == "" ||
			config.Netclient().CountryCode == "" || endpointHasChanged) {
		geoInfo, err := utils.GetGeoInfo()
		if err == nil {
			if config.Netclient().Location != geoInfo.Location {
				logger.Log(0, "setting location")
				config.Netclient().Location = geoInfo.Location
				publishMsg = true
			}
			if config.Netclient().CountryCode != geoInfo.CountryCode {
				logger.Log(0, "setting country code")
				config.Netclient().CountryCode = geoInfo.CountryCode
				publishMsg = true
			}
		}
	}

	if publishMsg {
		if err := config.WriteNetclientConfig(); err != nil {
			return err
		}
		slog.Info("publishing host update for endpoint changes")
		if fallback {
			err = hostServerUpdate(models.HostUpdate{Action: models.UpdateHost})
			if err != nil {
				logger.Log(0, "could not publish endpoint change", err.Error())
				HandleHostTenantAuthFailure(err)
				return err
			}
		} else {
			if err := PublishHostUpdate(config.CurrServer, models.UpdateHost); err != nil {
				logger.Log(0, "could not publish endpoint change", err.Error())
				HandleHostTenantAuthFailure(err)
				return err
			}
		}
	}
	go CheckEgressDomainUpdates()
	if restartDaemon {
		if err := daemon.Restart(); err != nil {
			slog.Error("failed to restart daemon", "error", err)
		}
	}

	return err
}

// publishes a message to server to update peers on this peer's behalf
func publishSignal(node *config.Node, signal byte) error {
	if err := publish(node.Server, fmt.Sprintf("signal/%s/%s", node.Server, node.ID), []byte{signal}, 1); err != nil {
		return err
	}
	return nil
}

// publishes a blank message to the topic to clear the unwanted retained message
func clearRetainedMsg(client mqtt.Client, topic string) {
	if token := client.Publish(topic, 0, true, []byte{}); token.Error() != nil {
		logger.Log(0, "failed to clear retained message: ", topic, token.Error().Error())
	}
}

// ipv6SameNetworkPrefix reports whether a and b share the same /64 network
// prefix (typical SLAAC/privacy temporary address rotation). Missing or
// non-IPv6 values are not considered the same network.
func ipv6SameNetworkPrefix(a, b net.IP) bool {
	a = a.To16()
	b = b.To16()
	if a == nil || b == nil || a.To4() != nil || b.To4() != nil {
		return false
	}
	if a.IsUnspecified() || b.IsUnspecified() {
		return false
	}
	mask := net.CIDRMask(64, 128)
	return a.Mask(mask).Equal(b.Mask(mask))
}

// settlePublicIP returns the public address of a family (4 or 6) after a probe
// and whether a probe found it. If the probe is empty, the known address is kept
// while the host has an uplink address of that family, else the probe is retried.
func settlePublicIP(proto int, known, probed net.IP, hasUplinkAddr func(proto int) bool, retry func(proto int) net.IP) (ip net.IP, found bool) {
	if probed == nil && known != nil {
		if hasUplinkAddr(proto) {
			slog.Debug("public IP probe failed, keeping known address", "proto", proto, "known", known)
			return known, false
		}
		probed = retry(proto)
	}
	return probed, probed != nil
}
