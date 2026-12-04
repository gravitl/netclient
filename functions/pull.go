package functions

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

var pMutex = sync.Mutex{} // used to mutex functions for pull

// fetchHostPull GETs /api/v1/host without applying the response to local config.
// Used by list (server-backed) and by Pull (which then writes config).
func fetchHostPull(resetIfFailedOvered, refresh bool) (models.HostPull, error) {
	pullResponse, err := nmclient.FetchHostPull(resetIfFailedOvered, refresh)
	if err != nil {
		serverName := config.CurrServer
		if ClearEnrollmentIfHostMissing(serverName, err) {
			logger.Log(0, "pull failed for server", serverName, "host missing on server; enrollment cleared")
		}
		if denyErr := auth.AsMDMDenied(err); errors.Is(denyErr, auth.ErrMDMDenied) {
			fmt.Fprintln(os.Stderr, MDMDeniedMessage)
			return models.HostPull{}, denyErr
		}
		return models.HostPull{}, err
	}
	return pullResponse, nil
}

// Pull pulls the latest config from the server.
// refresh asks the server to recompute host peer cache on demand (startup only).
// A 401 does not delete local server registration (servers.json).
func Pull(restart bool, resetIfFailedOvered bool, refresh bool) (models.HostPull, bool, bool, error) {
	pMutex.Lock()
	defer pMutex.Unlock()
	logger.Log(0, "host pull starting:", pullCaller(),
		fmt.Sprintf("restart=%v reset_failover=%v refresh=%v", restart, resetIfFailedOvered, refresh))

	pullResponse, err := fetchHostPull(resetIfFailedOvered, refresh)
	if err != nil {
		logger.Log(0, "pull failed:", err.Error())
		return models.HostPull{}, false, false, err
	}

	serverName := config.CurrServer
	slog.Debug("host pull response",
		"server", serverName,
		"host_id", pullResponse.Host.ID.String(),
		"host.Nodes", pullResponse.Host.Nodes,
		"pull.Nodes", debugServerNodeSummary(pullResponse.Nodes),
		"peers", len(pullResponse.Peers),
		"local_before_sync", debugLocalNodeSummary())
	slog.Debug("pull before SetNodes",
		"server", serverName,
		"pull.Nodes", debugServerNodeSummary(pullResponse.Nodes),
		"host.Nodes", pullResponse.Host.Nodes,
		"empty", len(pullResponse.Nodes) == 0,
		"local_before", debugLocalNodeSummary())

	result, err := nmclient.ApplyHostPull(pullResponse, nmclient.ApplyPullHooks{
		PreserveConnections: PreserveConnectionsAfterSync,
		UpdateHost: func(host *schema.Host) {
			UpdateHostFromServer(host)
		},
		FilterDNS: FilterDnsNameservers,
	})
	if err != nil {
		logger.Log(0, "pull failed:", err.Error())
		return models.HostPull{}, result.ResetInterface, result.ReplacePeers, err
	}

	slog.Debug("host pull sync complete",
		"server", serverName,
		"local", debugLocalNodeSummary(),
		"peers", len(config.Netclient().HostPeers))

	if result.MetricsPortChanged {
		restart = true
	}
	if restart {
		logger.Log(0, "restarting daemon after pull")
		if err := daemon.Restart(); err != nil {
			logger.Log(0, "restart after pull failed:", err.Error())
			return models.HostPull{}, result.ResetInterface, result.ReplacePeers, err
		}
		return models.HostPull{}, result.ResetInterface, result.ReplacePeers, nil
	}
	return pullResponse, result.ResetInterface, result.ReplacePeers, nil
}

// pullCaller names who requested the host pull (skips this file's frames).
func pullCaller() string {
	for skip := 2; skip < 8; skip++ {
		pc, file, line, ok := runtime.Caller(skip)
		if !ok {
			break
		}
		if filepath.Base(file) == "pull.go" {
			continue
		}
		name := "unknown"
		if fn := runtime.FuncForPC(pc); fn != nil {
			name = fn.Name()
		}
		return fmt.Sprintf("%s (%s:%d)", name, filepath.Base(file), line)
	}
	return "unknown"
}
