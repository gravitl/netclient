package functions

import (
	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
)

func init() {
	// Host builds refresh the live iface and bounce the service after a 401
	// clears local enrollment. Mobile leaves this nil so auth stays portable.
	auth.AfterUnauthorizedServerCleanup = func(serverName string) {
		if err := wireguard.SetPeers(true); err != nil {
			logger.Log(0, "interface not up, failed to remove peers for", serverName)
		}
		_ = daemon.Restart()
	}
}
