package functions

import (
	"context"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/internal/appproxy"
	"github.com/gravitl/netclient/internal/proxyuplink"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

func reconcileAppProxy(assignments []models.AppProxyAssignment, peers models.PeerMap) {
	tenant := ""
	if h := config.Netclient(); h != nil {
		tenant = h.TenantID
		appproxy.Advertise(&h.Host)
		config.UpdateNetclient(*h)
	}
	if peers == nil {
		peers = proxyuplink.CachedPeerIDs()
	}
	appproxy.UpdatePeerIDs(peers, tenant)
	if assignments != nil {
		appproxy.SetAssignments(assignments)
	}
	appproxy.RefreshNeedClient()
	if err := appproxy.Reconcile(context.Background()); err != nil {
		slog.Warn("app proxy reconcile", "error", err)
	}
	if appproxy.Consuming() {
		wireguard.SetAppProxyRoutes()
	} else {
		wireguard.RemoveAppProxyRoutes()
	}
}

func stopAppProxy() {
	wireguard.RemoveAppProxyRoutes()
	appproxy.StopAll()
}
