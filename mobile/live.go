package mobile

import (
	"context"

	"github.com/gravitl/netclient/agent"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
)

// liveHandler bridges agent runtime events into the mobile Client.
type liveHandler struct {
	c *Client
}

func (h *liveHandler) OnPeerUpdate(_ nmclient.PeerUpdateResult) {
	h.c.mu.Lock()
	h.c.notifyStatusLocked()
	h.c.notifyTunnelLocked()
	h.c.mu.Unlock()
}

func (h *liveHandler) OnPullApplied(_ models.HostPull, _ nmclient.ApplyPullResult) {
	h.c.mu.Lock()
	h.c.notifyStatusLocked()
	h.c.notifyTunnelLocked()
	h.c.mu.Unlock()
}

func (h *liveHandler) OnSessionEnded(reason string) {
	if h.c == nil {
		return
	}
	// Async: ClearSession stops the agent/MQTT; must not run inside the MQTT callback.
	go func(c *Client, why string) {
		_ = c.ClearSession()
		c.notifyError(ErrCodeNetwork, "session ended: "+why)
	}(h.c, reason)
}

func (h *liveHandler) OnError(message string) {
	h.c.notifyError(ErrCodeNetwork, message)
}

// StartLiveUpdates starts the shared agent runtime (MQTT, fallback pull,
// check-in, metrics, IGW health). Safe to call multiple times.
func (c *Client) StartLiveUpdates() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		return
	}
	c.startLiveLocked()
}

// StopLiveUpdates stops the shared agent runtime. Call from the main app
// before handing control-plane ownership to the Packet Tunnel extension.
func (c *Client) StopLiveUpdates() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopLiveLocked()
}

func (c *Client) startLiveLocked() {
	if c.agent != nil && c.agent.Running() {
		return
	}
	if c.agent == nil {
		c.agent = &agent.Runtime{}
	}
	sess := c.session()
	err := c.agent.Start(context.Background(), agent.Options{
		Handler:            &liveHandler{c: c},
		Hooks:              nmclient.ApplyPullHooks{PreserveConnections: nmclient.PreserveConnectedFlags},
		EnableMQTT:         true,
		EnableFallbackPull: true,
		EnableCheckIn:      true,
		EnableMetrics:      true,
		EnableIGWHealth:    true,
		DetectPublicIP:     nmclient.DetectPublicIP,
		DeviceOpts:         mobileDeviceOpts,
		SessionAuth: func() (server, token, username, tenantID string) {
			return sess.snapshot()
		},
	})
	if err != nil {
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
	}
}

func (c *Client) stopLiveLocked() {
	if c.agent != nil {
		c.agent.Stop()
	}
	if c.stopHealth != nil {
		close(c.stopHealth)
		c.stopHealth = nil
	}
}
