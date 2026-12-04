package device

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/metrics"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

const (
	defaultMetricsPort    = 51821
	exitOverlayProbeGrace = 4 * time.Second
)

var (
	overlayConnectedAtMu sync.Mutex
	overlayConnectedAt   time.Time
)

// NoteExitOverlayConnected starts the overlay probe grace clock (call after
// the VPN tunnel is up / network connected).
func NoteExitOverlayConnected() {
	overlayConnectedAtMu.Lock()
	overlayConnectedAt = time.Now()
	overlayConnectedAtMu.Unlock()
}

// WaitExitOverlayProbeGrace blocks until the grace window after NoteExitOverlayConnected.
func WaitExitOverlayProbeGrace() {
	overlayConnectedAtMu.Lock()
	at := overlayConnectedAt
	overlayConnectedAtMu.Unlock()
	if at.IsZero() {
		return
	}
	remaining := exitOverlayProbeGrace - time.Since(at)
	if remaining > 0 {
		time.Sleep(remaining)
	}
}

// OverlayProbe probes reachability/latency to an overlay address on the metrics port.
// When nil, metrics.PeerConnStatus is used.
type OverlayProbe func(addr string, port int) (ok bool, latencyMs int64)

// AttachOverlayLatenciesOptions controls overlay ranking probes.
type AttachOverlayLatenciesOptions struct {
	Probe OverlayProbe
	// SkipGrace skips the post-connect grace wait.
	SkipGrace bool
}

// AttachOverlayLatencies fills LatencyMs / Status on exit nodes via TCP probes
// to each exit's overlay address on the metrics port. It does not touch
// WireGuard underlay pins or host devices.
func AttachOverlayLatencies(network string, nodes []models.DeviceExitNode, opts AttachOverlayLatenciesOptions) []models.DeviceExitNode {
	if len(nodes) == 0 {
		return nodes
	}
	if !opts.SkipGrace {
		WaitExitOverlayProbeGrace()
	}
	probe := opts.Probe
	if probe == nil {
		probe = defaultOverlayProbe
	}
	port := metricsPort()
	var wg sync.WaitGroup
	var mu sync.Mutex
	type hit struct {
		i       int
		ok      bool
		latency int64
	}
	var hits []hit
	probed := 0
	for i := range nodes {
		if !nodes[i].Status {
			nodes[i].LatencyMs = exitNodeLatencyNone
			continue
		}
		addr := overlayProbeAddr(nodes[i])
		if addr == "" {
			continue
		}
		probed++
		wg.Add(1)
		go func(i int, addr string) {
			defer wg.Done()
			ok, latency := probe(addr, port)
			if !ok {
				ok, latency = probe(addr, port)
			}
			mu.Lock()
			hits = append(hits, hit{i: i, ok: ok, latency: latency})
			mu.Unlock()
		}(i, addr)
	}
	wg.Wait()
	anyOK := false
	for _, h := range hits {
		if h.ok {
			anyOK = true
			break
		}
	}
	for _, h := range hits {
		applyOverlayProbe(&nodes[h.i], h.ok, h.latency, anyOK)
	}
	markNearest(nodes)
	slog.Info("exit node latencies attached",
		"network", network, "nodes", len(nodes), "mode", "overlay", "probed", probed, "metrics_port", port)
	return nodes
}

func defaultOverlayProbe(addr string, port int) (bool, int64) {
	return metrics.PeerConnStatus(addr, port, 1)
}

func metricsPort() int {
	if server := config.GetServer(config.CurrServer); server != nil && server.MetricsPort > 0 {
		return server.MetricsPort
	}
	return defaultMetricsPort
}

func overlayProbeAddr(n models.DeviceExitNode) string {
	if addr := strings.TrimSpace(n.Address); addr != "" {
		if ip := net.ParseIP(addr); ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
			return ip.String()
		}
	}
	if addr := strings.TrimSpace(n.Address6); addr != "" {
		if ip := net.ParseIP(addr); ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
			return ip.String()
		}
	}
	return ""
}

func applyOverlayProbe(n *models.DeviceExitNode, ok bool, latency int64, decisive bool) {
	if n == nil {
		return
	}
	if ok {
		n.Status = true
		n.LatencyMs = latency
		return
	}
	n.LatencyMs = exitNodeLatencyTO
	if decisive {
		n.Status = false
	}
}

func markNearest(nodes []models.DeviceExitNode) {
	best := -1
	bestLat := int64(1 << 30)
	for i := range nodes {
		nodes[i].Nearest = false
		if !nodes[i].Status {
			continue
		}
		lat := nodes[i].LatencyMs
		if lat > exitNodeLatencyNone && lat < exitNodeLatencyTO && lat < bestLat {
			bestLat = lat
			best = i
		}
	}
	if best >= 0 {
		nodes[best].Nearest = true
	}
}

// ProbeSelectedExit reports whether the selected exit answers on the overlay.
func ProbeSelectedExit(node models.DeviceExitNode) bool {
	addr := overlayProbeAddr(node)
	if addr == "" {
		return false
	}
	ok, _ := defaultOverlayProbe(addr, metricsPort())
	return ok
}
