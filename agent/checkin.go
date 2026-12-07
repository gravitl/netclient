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

	// Initial check-in so the server sees the host promptly.
	if r.opts.EnableCheckIn {
		_ = nmclient.PublishCheckIn()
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
				slog.Debug("agent: check-in failed", "error", err)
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
			if r.opts.DetectPublicIP != nil {
				ip4, ip6 := r.opts.DetectPublicIP()
				_ = ip4
				_ = ip6
				// Callers that need publish-on-change should do it inside DetectPublicIP.
			}
			_ = nmclient.PublishHostUpdate(models.HostUpdate{Action: models.UpdateHost})
		}
	}
}

func (r *Runtime) publishMetricsOnce() {
	server := config.GetServer(config.CurrServer)
	if server == nil || !server.IsPro {
		return
	}
	response, err := nmclient.FetchPeerInfo()
	if err != nil {
		slog.Debug("agent: peer info for metrics", "error", err)
		return
	}
	metricsPort := server.MetricsPort
	if metricsPort == 0 {
		metricsPort = 51821
	}
	for _, node := range config.GetNodes() {
		if !node.Connected {
			continue
		}
		peerMap, ok := response.NetworkPeerIDs[schema.NetworkID(node.Network)]
		if !ok {
			continue
		}
		node := node
		go r.publishNodeMetrics(&node, metricsPort, peerMap)
	}
}

func (r *Runtime) publishNodeMetrics(node *config.Node, metricPort int, peerInfo models.PeerMap) {
	m, err := metrics.Collect(node.Network, peerInfo, metricPort)
	if err != nil {
		slog.Debug("agent: metrics collect", "network", node.Network, "error", err)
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
		slog.Debug("agent: metrics publish", "error", err)
	}
}
