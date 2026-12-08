// Package agent is the portable Netmaker agent runtime shared by the host
// daemon and the mobile SDK. It owns control-plane loops that do not require
// OS VPN/firewall packages. See docs/agent-parity.md for the frozen checklist.
package agent

import (
	"context"
	"net"
	"sync"

	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/mqctrl"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

// Handler receives runtime events after local config is updated.
type Handler interface {
	OnPeerUpdate(result nmclient.PeerUpdateResult)
	OnPullApplied(pull models.HostPull, result nmclient.ApplyPullResult)
	OnSessionEnded(reason string)
	OnError(message string)
}

// BrokerStatus reports whether an externally owned MQTT client is connected.
// Used by the daemon when EnableMQTT is false but fallback still needs to know
// if the broker is up.
type BrokerStatus func() bool

// DetectPublicIP optionally refreshes underlay public IPs (daemon injects STUN).
type DetectPublicIP func() (ipv4, ipv6 net.IP)

// Options configures which portable loops to start.
type Options struct {
	Handler Handler
	Hooks   nmclient.ApplyPullHooks

	// EnableMQTT starts mqctrl (peers/host). Disable when the caller owns MQTT
	// (desktop daemon) and pass BrokerConnected instead.
	EnableMQTT bool
	// BrokerConnected is consulted by the fallback loop when EnableMQTT is
	// false. When EnableMQTT is true, mqctrl.Running is used.
	BrokerConnected BrokerStatus

	EnableFallbackPull bool
	EnableCheckIn      bool
	EnableMetrics      bool
	EnableIGWHealth    bool

	// DeviceOpts used for IGW health / failover device API calls.
	DeviceOpts device.Options
	// SessionAuth returns server,token,username,tenant for IGW health.
	SessionAuth func() (server, token, username, tenantID string)

	DetectPublicIP DetectPublicIP
}

// Runtime owns the portable agent loops.
type Runtime struct {
	mu       sync.Mutex
	running  bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mq       *mqctrl.Controller
	failover *device.ExitFailover
	opts     Options
}

// Start launches enabled loops. parent cancellation or Stop() ends the loops.
// Safe to call once; subsequent calls no-op while running.
func (r *Runtime) Start(parent context.Context, opts Options) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	r.opts = opts
	ctx, cancel := context.WithCancel(parent)
	r.cancel = cancel

	if opts.EnableMQTT {
		r.mq = &mqctrl.Controller{}
		if err := r.mq.Start(mqctrl.Options{
			Handler: mqttHandler{r: r},
			Hooks:   opts.Hooks,
			OnCollectMetrics: func() {
				go r.publishMetricsOnce()
			},
		}); err != nil {
			cancel()
			r.cancel = nil
			return err
		}
	}

	if opts.EnableFallbackPull {
		r.wg.Add(1)
		go r.fallbackLoop(ctx)
	}
	if opts.EnableCheckIn || opts.EnableMetrics {
		r.wg.Add(1)
		go r.checkinLoop(ctx)
	}
	if opts.EnableIGWHealth {
		if r.failover == nil {
			r.failover = device.NewExitFailover()
		}
		r.wg.Add(1)
		go r.igwHealthLoop(ctx)
	}

	r.running = true
	slog.Info("agent: runtime started",
		"mqtt", opts.EnableMQTT,
		"fallback", opts.EnableFallbackPull,
		"checkin", opts.EnableCheckIn,
		"metrics", opts.EnableMetrics,
		"igw", opts.EnableIGWHealth,
		"detect_public_ip", opts.DetectPublicIP != nil)
	return nil
}

// Stop cancels loops and disconnects MQTT.
func (r *Runtime) Stop() {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	cancel := r.cancel
	mq := r.mq
	r.running = false
	r.cancel = nil
	r.mq = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if mq != nil {
		mq.Stop()
	}
	r.wg.Wait()
	slog.Info("agent: runtime stopped")
}

// Running reports whether Start has been called and Stop has not.
func (r *Runtime) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// MQTTConnected reports mqctrl connection when EnableMQTT was used.
func (r *Runtime) MQTTConnected() bool {
	r.mu.Lock()
	mq := r.mq
	r.mu.Unlock()
	return mq != nil && mq.Running()
}

func (r *Runtime) brokerUp() bool {
	r.mu.Lock()
	opts := r.opts
	mq := r.mq
	r.mu.Unlock()
	if opts.EnableMQTT {
		return mq != nil && mq.Running()
	}
	if opts.BrokerConnected != nil {
		return opts.BrokerConnected()
	}
	return false
}

func (r *Runtime) emitError(msg string) {
	r.mu.Lock()
	h := r.opts.Handler
	r.mu.Unlock()
	if h != nil {
		h.OnError(msg)
	}
}

func (r *Runtime) emitPeer(result nmclient.PeerUpdateResult) {
	r.mu.Lock()
	h := r.opts.Handler
	r.mu.Unlock()
	if h != nil {
		h.OnPeerUpdate(result)
	}
}

func (r *Runtime) emitPull(pull models.HostPull, result nmclient.ApplyPullResult) {
	r.mu.Lock()
	h := r.opts.Handler
	r.mu.Unlock()
	if h != nil {
		h.OnPullApplied(pull, result)
	}
}

type mqttHandler struct{ r *Runtime }

func (h mqttHandler) OnPeerUpdate(result nmclient.PeerUpdateResult) {
	h.r.emitPeer(result)
}

func (h mqttHandler) OnPullApplied(pull models.HostPull, result nmclient.ApplyPullResult) {
	h.r.emitPull(pull, result)
}

func (h mqttHandler) OnSessionEnded(reason string) {
	h.r.emitSessionEnded(reason)
}

func (h mqttHandler) OnError(message string) {
	h.r.emitError(message)
}

func (r *Runtime) emitSessionEnded(reason string) {
	r.mu.Lock()
	h := r.opts.Handler
	r.mu.Unlock()
	if h != nil {
		h.OnSessionEnded(reason)
	}
}

// RefreshMQTTSubscriptions re-subscribes node/DNS topics after local join/leave.
func (r *Runtime) RefreshMQTTSubscriptions() {
	r.mu.Lock()
	mq := r.mq
	r.mu.Unlock()
	if mq != nil {
		mq.RefreshSubscriptions()
	}
}
