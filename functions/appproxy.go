package functions

import (
	"context"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/dns"
	"github.com/gravitl/netclient/internal/appproxy"
	"github.com/gravitl/netclient/internal/proxyuplink"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

func reconcileAppProxy(assignments []models.AppProxyAssignment, peers models.PeerMap) {
	slog.Debug("appproxy reconcile", "assignments", len(assignments), "peers", len(peers))
	for i, a := range assignments {
		slog.Debug("appproxy assignment", "index", i, "id", a.ID, "network", a.Network, "consumer", a.Consumer, "domains", a.Domains, "gateways", len(a.Gateways))
	}
	tenant := ""
	if h := config.Netclient(); h != nil {
		tenant = h.TenantID
		appproxy.Advertise(&h.Host)
		config.UpdateNetclient(*h)
		slog.Debug("appproxy advertised capabilities", "consumer", h.AppProxyConsumer, "gateway", h.AppProxyGateway, "tenant", tenant)
	}
	if peers == nil {
		peers = proxyuplink.CachedPeerIDs()
		slog.Debug("appproxy using cached peer IDs", "count", len(peers))
	}
	appproxy.UpdatePeerIDs(peers, tenant)
	if assignments != nil {
		appproxy.SetAssignments(assignments)
	} else {
		slog.Debug("appproxy assignments is nil; keeping previous publication")
	}
	appproxy.RefreshNeedClient()
	slog.Debug("appproxy userspace requirement", "needed", appproxy.NeedsUserspaceWG())
	if err := appproxy.Reconcile(context.Background()); err != nil {
		slog.Warn("app proxy reconcile", "error", err)
	}
	if appproxy.Consuming() {
		slog.Debug("appproxy consuming; installing synthetic routes")
		wireguard.SetAppProxyRoutes()
	} else {
		slog.Debug("appproxy not consuming; removing synthetic routes")
		wireguard.RemoveAppProxyRoutes()
	}
	dns.SyncAppProxyMatchDomains()
}

func stopAppProxy() {
	slog.Debug("appproxy stop")
	wireguard.RemoveAppProxyRoutes()
	appproxy.StopAll()
	dns.SyncAppProxyMatchDomains()
}
