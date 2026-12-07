package agent

import (
	"context"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/nmclient"
	"golang.org/x/exp/slog"
)

const fallbackInterval = 30 * time.Second

func (r *Runtime) fallbackLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(fallbackInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runFallbackOnce()
		}
	}
}

func (r *Runtime) runFallbackOnce() {
	if config.CurrServer == "" || !config.IsRegistered() {
		return
	}
	if r.brokerUp() {
		return
	}
	r.mu.Lock()
	hooks := r.opts.Hooks
	r.mu.Unlock()

	slog.Info("agent: mqtt fallback pull")
	pull, result, err := nmclient.Pull(false, false, hooks)
	if err != nil {
		slog.Warn("agent: fallback pull failed", "error", err)
		r.emitError(err.Error())
		return
	}
	r.emitPull(pull, result)
}
