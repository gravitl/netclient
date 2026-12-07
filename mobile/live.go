package mobile

import (
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/mqctrl"
	"github.com/gravitl/netclient/nmclient"
	"golang.org/x/exp/slog"
)

const igwHealthInterval = 5 * time.Second

// liveHandler bridges mqctrl into the mobile Client.
type liveHandler struct {
	c *Client
}

func (h *liveHandler) OnPeerUpdate(_ nmclient.PeerUpdateResult) {
	h.c.mu.Lock()
	h.c.notifyStatusLocked()
	h.c.notifyTunnelLocked()
	h.c.mu.Unlock()
}

func (h *liveHandler) OnError(message string) {
	h.c.notifyError(ErrCodeNetwork, message)
}

// StartLiveUpdates starts MQTT + IGW health after the OS VPN is up.
// Safe to call multiple times; no-ops if already running.
func (c *Client) StartLiveUpdates() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		return
	}
	c.startLiveLocked()
}

func (c *Client) startLiveLocked() {
	if c.mq != nil && c.mq.Running() {
		return
	}
	if c.mq == nil {
		c.mq = &mqctrl.Controller{}
	}
	if err := c.mq.Start(mqctrl.Options{
		Handler: &liveHandler{c: c},
		Hooks: nmclient.ApplyPullHooks{
			PreserveConnections: nmclient.PreserveConnectedFlags,
		},
	}); err != nil {
		slog.Warn("mobile: mqtt start failed", "error", err)
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
	}
	c.startIGWHealthLocked()
}

func (c *Client) stopLiveLocked() {
	if c.mq != nil {
		c.mq.Stop()
	}
	if c.stopHealth != nil {
		close(c.stopHealth)
		c.stopHealth = nil
	}
}

func (c *Client) startIGWHealthLocked() {
	if c.stopHealth != nil {
		return
	}
	if c.failover == nil {
		c.failover = device.NewExitFailover()
	}
	stop := make(chan struct{})
	c.stopHealth = stop
	go c.igwHealthLoop(stop)
}

func (c *Client) igwHealthLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(igwHealthInterval)
	defer ticker.Stop()
	var failCount int
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if !c.checkSelectedExitHealthy() {
				failCount++
				if failCount < 2 {
					continue
				}
				failCount = 0
				c.handleExitUnhealthy()
			} else {
				failCount = 0
			}
		}
	}
}

func (c *Client) checkSelectedExitHealthy() bool {
	_, token, user, tenant := c.session().snapshot()
	if token == "" {
		return true
	}
	network := device.ResolveExitNetwork(mobileDeviceOpts, user, tenant, config.CurrServer, token)
	if network == "" {
		return true
	}
	if !device.DesiredWantsIGW(user, tenant) {
		return true
	}
	node, err := device.GetSelectedExitNode(mobileDeviceOpts, network, token, false)
	if err != nil || node == nil || node.EgressID == "" {
		return true
	}
	return device.ProbeSelectedExit(*node)
}

func (c *Client) handleExitUnhealthy() {
	_, token, user, tenant := c.session().snapshot()
	if token == "" {
		return
	}
	c.mu.Lock()
	failover := c.failover
	if failover == nil {
		failover = device.NewExitFailover()
		c.failover = failover
	}
	c.mu.Unlock()

	node, err := failover.HandleUnhealthy(mobileDeviceOpts, user, tenant, config.CurrServer, token, nil)
	if err != nil {
		slog.Warn("mobile: exit failover", "error", err)
		return
	}
	if node != nil {
		_ = c.Refresh()
	} else {
		c.mu.Lock()
		c.notifyTunnelLocked()
		c.mu.Unlock()
	}
}
