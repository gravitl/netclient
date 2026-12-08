package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/metrics"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"golang.org/x/exp/slog"
)

const (
	defaultCheckInInterval  = 2 * time.Minute
	defaultMetricsInterval  = 15 * time.Minute
	defaultHostSettingsTick = 1 * time.Minute
)

func (r *Runtime) checkinLoop(ctx context.Context) {
	defer r.wg.Done()

	checkInTicker := time.NewTicker(defaultCheckInInterval)
	defer checkInTicker.Stop()

	metricMin := defaultMetricsInterval
	if srv := config.GetServer(config.CurrServer); srv != nil {
		if i, err := strconv.Atoi(srv.MetricInterval); err == nil && i > 0 {
			metricMin = time.Duration(i) * time.Minute
		}
	}
	metricTicker := time.NewTicker(metricMin)
	defer metricTicker.Stop()

	hostTicker := time.NewTicker(defaultHostSettingsTick)
	defer hostTicker.Stop()

	// Initial check-in + public IP detect so the server sees the host promptly.
	if r.opts.EnableCheckIn {
		if err := nmclient.PublishCheckIn(); err != nil {
			slog.Warn("agent: initial check-in failed", "error", err)
		}
		r.runPublicIPDetect()
	}
	// First metrics pass soon after start (full interval still applies after).
	if r.opts.EnableMetrics {
		go r.publishMetricsOnce()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-checkInTicker.C:
			if !r.opts.EnableCheckIn || config.CurrServer == "" {
				continue
			}
			if err := nmclient.PublishCheckIn(); err != nil {
				slog.Warn("agent: check-in failed", "error", err)
			}
		case <-metricTicker.C:
			if !r.opts.EnableMetrics || config.CurrServer == "" {
				continue
			}
			r.publishMetricsOnce()
		case <-hostTicker.C:
			if !r.opts.EnableCheckIn || config.CurrServer == "" {
				continue
			}
			r.runPublicIPDetect()
			// Heartbeat host update (endpoints already applied by DetectPublicIP).
			if err := nmclient.PublishHostUpdate(models.HostUpdate{Action: models.UpdateHost}); err != nil {
				slog.Warn("agent: host update failed", "error", err)
			}
		}
	}
}

func (r *Runtime) runPublicIPDetect() {
	if r.opts.DetectPublicIP == nil {
		return
	}
	ip4, ip6 := r.opts.DetectPublicIP()
	slog.Debug("agent: public IP detect", "ipv4", ip4, "ipv6", ip6)
}

func (r *Runtime) publishMetricsOnce() {
	server := config.GetServer(config.CurrServer)
	if server == nil || !server.IsPro {
		slog.Debug("agent: metrics skipped (nil server or not pro)")
		return
	}
	response, err := nmclient.FetchPeerInfo()
	if err != nil {
		slog.Warn("agent: peer info for metrics", "error", err)
		return
	}
	metricsPort := server.MetricsPort
	if metricsPort == 0 {
		metricsPort = 51821
	}
	published := 0
	for _, node := range config.GetNodes() {
		if !node.Connected {
			continue
		}
		peerMap, ok := response.NetworkPeerIDs[schema.NetworkID(node.Network)]
		if !ok {
			continue
		}
		node := node
		published++
		go r.publishNodeMetrics(&node, metricsPort, peerMap)
	}
	slog.Info("agent: metrics collect started", "networks", published, "port", metricsPort)
}

func (r *Runtime) publishNodeMetrics(node *config.Node, metricPort int, peerInfo models.PeerMap) {
	m, err := metrics.Collect(node.Network, peerInfo, metricPort)
	if err != nil {
		slog.Warn("agent: metrics collect", "network", node.Network, "error", err)
		// Still publish connectivity map from Collect's partial fill when possible.
		if m == nil {
			return
		}
	}
	m.Network = node.Network
	m.NodeName = config.Netclient().Name
	m.NodeID = node.ID.String()
	if _, err := json.Marshal(m); err != nil {
		return
	}
	hu := models.HostUpdate{
		Action:     models.UpdateMetrics,
		Node:       models.Node{CommonNode: node.CommonNode},
		NewMetrics: *m,
	}
	if err := nmclient.PublishHostUpdate(hu); err != nil {
		slog.Warn("agent: metrics publish", "error", err)
		return
	}
	slog.Info("agent: metrics published", "network", node.Network, "peers", len(m.Connectivity))
}
