package agent

import (
	"context"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/nmclient"
	"golang.org/x/exp/slog"
)

const igwHealthInterval = 5 * time.Second

func (r *Runtime) igwHealthLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(igwHealthInterval)
	defer ticker.Stop()
	var failCount int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !r.checkSelectedExitHealthy() {
				failCount++
				if failCount < 2 {
					continue
				}
				failCount = 0
				r.handleExitUnhealthy()
			} else {
				failCount = 0
			}
		}
	}
}

func (r *Runtime) sessionCreds() (server, token, user, tenant string) {
	r.mu.Lock()
	authFn := r.opts.SessionAuth
	r.mu.Unlock()
	if authFn == nil {
		return "", "", "", ""
	}
	return authFn()
}

func (r *Runtime) checkSelectedExitHealthy() bool {
	_, token, user, tenant := r.sessionCreds()
	if token == "" {
		return true
	}
	r.mu.Lock()
	opts := r.opts.DeviceOpts
	r.mu.Unlock()

	network := device.ResolveExitNetwork(opts, user, tenant, config.CurrServer, token)
	if network == "" {
		return true
	}
	if !device.DesiredWantsIGW(user, tenant) {
		return true
	}
	node, err := device.GetSelectedExitNode(opts, network, token, false)
	if err != nil || node == nil || node.EgressID == "" {
		return true
	}
	return device.ProbeSelectedExit(*node)
}

func (r *Runtime) handleExitUnhealthy() {
	_, token, user, tenant := r.sessionCreds()
	if token == "" {
		return
	}
	r.mu.Lock()
	opts := r.opts.DeviceOpts
	if r.failover == nil {
		r.failover = device.NewExitFailover()
	}
	failover := r.failover
	hooks := r.opts.Hooks
	r.mu.Unlock()

	node, err := failover.HandleUnhealthy(opts, user, tenant, config.CurrServer, token, nil)
	if err != nil {
		slog.Warn("agent: exit failover", "error", err)
		r.emitError(err.Error())
		return
	}
	if node == nil {
		return
	}
	pull, result, err := nmclient.Pull(true, false, hooks)
	if err != nil {
		slog.Warn("agent: refresh after failover", "error", err)
		r.emitError(err.Error())
		return
	}
	r.emitPull(pull, result)
}
