package functions

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"net"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	externalip "github.com/glendc/go-external-ip"
	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/cache"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/dns"
	"github.com/gravitl/netclient/firewall"
	"github.com/gravitl/netclient/flow"
	"github.com/gravitl/netclient/internal/proxyuplink"
	"github.com/gravitl/netclient/local"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/networking"
	"github.com/gravitl/netclient/sshserver"
	"github.com/gravitl/netclient/stun"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/logic"
	"github.com/gravitl/netmaker/models"
	nmncutils "github.com/gravitl/netmaker/netclient/ncutils"
	"github.com/gravitl/netmaker/schema"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	lastNodeUpdate   = "lnu"
	lastDNSUpdate    = "ldu"
	lastALLDNSUpdate = "ladu"
	// MQ_TIMEOUT - timeout for MQ
	MQ_TIMEOUT = 30
)

var (
	Mqclient     mqtt.Client
	messageCache = new(sync.Map)
)

type cachedMessage struct {
	Message  string
	LastSeen time.Time
}

// Daemon runs netclient daemon
func Daemon() {
	slog.Info("starting netclient daemon", "version", config.Version)
	// Distinct marker so a copied Windows binary can be verified in winsw/console logs.
	slog.Debug("build marker: connect-disconnect skips host pull (NM-356)")
	daemon.SetDaemonMode()
	if daemon.MigrateWindowsService() {
		logger.Log(0, "windows service retargeted; exiting so Program Files can start")
		return
	}
	daemon.RemoveAllLockFiles()
	if err := ncutils.SavePID(); err != nil {
		slog.Error("unable to save PID on daemon startup", "error", err)
		os.Exit(1)
	}
	if !IsDesktopBuild() {
		if err := local.SetIPForwarding(); err != nil {
			slog.Warn("unable to set IPForwarding", "error", err)
		}
	}
	wg := sync.WaitGroup{}
	quit := make(chan os.Signal, 1)
	reset := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGTERM, os.Interrupt)
	signal.Notify(reset, syscall.SIGHUP)

	uiapiCtx, uiapiCancel := context.WithCancel(context.Background())
	defer uiapiCancel()
	// Desktop builds register StartUIAPI; headless leaves it nil (no :61820).
	if GUI.StartUIAPI != nil {
		GUI.StartUIAPI(uiapiCtx)
	}

	inProcessReset := make(chan chan struct{}, 1)
	daemon.SetInProcessReset(func(done chan struct{}) {
		select {
		case inProcessReset <- done:
		default:
			if done != nil {
				close(done)
			}
		}
	})

	cancel := startGoRoutines(&wg)

	for {
		select {
		case <-quit:
			slog.Info("shutting down netclient daemon")
			dns.GetDNSServerInstance().Stop()
			_ = flow.GetManager().Stop()
			//check if it needs to restore the default gateway
			checkAndRestoreDefaultGateway()
			closeRoutines([]context.CancelFunc{
				cancel,
			}, &wg)
			if GUI.StopUIAPI != nil {
				if err := GUI.StopUIAPI(); err != nil {
					slog.Warn("uiapi: error stopping desktop API", "error", err)
				}
			}
			config.FwClose()
			slog.Info("shutdown complete")
			return
		case <-reset:
			slog.Debug("daemon received RESET (SIGHUP)")
			// SIGHUP is not queued via RequestInProcessReset — mark busy here so
			// Connect waits instead of racing closeRoutines.Close.
			daemon.BeginInProcessReset()
			cancel = resetDaemonInProcess(cancel, &wg)
			daemon.EndInProcessReset()
		case done := <-inProcessReset:
			logger.Log(0, "daemon in-process reset")
			// Busy was begun in RequestInProcessReset (covers enqueue→run gap).
			cancel = resetDaemonInProcess(cancel, &wg)
			if done != nil {
				close(done)
			}
		}
	}
}

var resetMu sync.RWMutex

// resetDaemonInProcess rebuilds daemon goroutines without exiting, so the
// desktop API keeps serving the GUI during first-time registration.
func resetDaemonInProcess(cancel context.CancelFunc, wg *sync.WaitGroup) context.CancelFunc {
	resetMu.Lock()
	defer resetMu.Unlock()
	slog.Info("received reset")
	slog.Debug("[pqc] reset: stopping dns/flow")
	dns.GetDNSServerInstance().Stop()
	_ = flow.GetManager().Stop()
	slog.Debug("[pqc] reset: flushing firewall")
	config.FwClose()
	slog.Debug("[pqc] reset: firewall flushed")
	checkAndRestoreDefaultGateway()
	slog.Debug("[pqc] reset: stopping PQC manager")
	preparePQCDaemonReset()
	slog.Debug("[pqc] reset: PQC manager stopped")
	rebuilt := wireguard.BeginIfaceRebuild()
	slog.Debug("[pqc] reset: closing daemon routines")
	closeRoutines([]context.CancelFunc{
		cancel,
	}, wg)
	slog.Debug("[pqc] reset: daemon routines closed")
	slog.Info("resetting daemon")
	cancel = startGoRoutines(wg)
	rebuilt()
	slog.Debug("[pqc] reset: daemon routines restarted")
	return cancel
}

// checkAndRestoreDefaultGateway - tear down IGW routes before a daemon reset.
func checkAndRestoreDefaultGateway() {
	if len(config.Netclient().CurrGwNmIP) == 0 && len(config.Netclient().CurrGwNmIP6) == 0 {
		return
	}
	logger.Log(0, "tearing down internet gateway (daemon reset)")
	if err := wireguard.RestoreInternetGw(); err != nil {
		slog.Error("error restoring default gateway", "error", err.Error())
	}
}

func closeRoutines(closers []context.CancelFunc, wg *sync.WaitGroup) {
	// Stop TCP uplink before cancelling daemon ctx / closing the iface so
	// userspace Device.Close is not blocked on Bind.Send or proxy sessions.
	slog.Debug("[pqc] closeRoutines: stopping TCP uplink")
	slog.Debug("closeRoutines: StopAllTCPUplink")
	StopAllTCPUplink()

	for i := range closers {
		closers[i]()
	}
	if Mqclient != nil {
		Mqclient.Disconnect(250)
	}
	slog.Debug("[pqc] closeRoutines: waiting for daemon goroutines")
	wg.Wait()
	slog.Debug("[pqc] closeRoutines: daemon goroutines stopped")
	// Drop site-egress OS routes while the netmaker adapter still exists.
	// Wiping EgressRouteCache alone (below) left Windows CIDRs installed after
	// service stop / SIGHUP — same sticky-route issue as Desktop quit.
	wireguard.ClearEgressOnDaemonShutdown()
	// clear cache
	auth.CleanJwtToken()
	networking.ClearPeerInfoCache()
	cache.EndpointCache = sync.Map{}
	cache.SkipEndpointCache = sync.Map{}
	cache.EgressRouteCache.Range(func(key, _ any) bool {
		cache.EgressRouteCache.Delete(key)
		return true
	})
	clearAutoRelaySignalThrottle()
	slog.Info("closing netmaker interface")
	listenPort := 0
	userspace := wireguard.UserspaceWGActive()
	if cfg := config.Netclient(); cfg != nil {
		listenPort = cfg.ListenPort
	}
	slog.Debug("closeRoutines: before Close",
		"listenPort", listenPort,
		"userspaceWG", userspace,
		"portFree", ncutils.IsPortFree(listenPort))
	iface := wireguard.GetInterface()
	slog.Debug("[pqc] closeRoutines: closing interface")
	closeStart := time.Now()
	iface.Close()
	slog.Debug("[pqc] closeRoutines: interface closed")
	slog.Debug("closeRoutines: after Close",
		"elapsed", time.Since(closeStart),
		"portFree", ncutils.IsPortFree(listenPort))
	// Device.Close / LinkDel can release UDP asynchronously; wait so GetFreePort
	// in startGoRoutines does not bump ListenPort (e.g. 51821 → 51822).
	if listenPort > 0 && !ncutils.WaitForUDPPortFree(listenPort, 5*time.Second) {
		slog.Debug("closeRoutines: port STILL BUSY after wait", "port", listenPort)
		slog.Warn("WireGuard UDP listen port still busy after iface.Close", "port", listenPort)
	} else if listenPort > 0 {
		slog.Debug("closeRoutines: port free after wait", "port", listenPort)
	}
}

// startGoRoutines starts the daemon goroutines
func startGoRoutines(wg *sync.WaitGroup) context.CancelFunc {
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := config.ReadNetclientConfig(); err != nil {
		slog.Warn("error reading netclient config file", "error", err)
	}

	config.UpdateNetclient(*config.Netclient())
	ncutils.SetInterfaceName(config.Netclient().Interface)
	if err := config.ReadServerConf(); err != nil {
		slog.Warn("error reading server map from disk", "error", err)
	}
	// Seed last-known API/broker IPs for underlay pins + scoped DNS fallback.
	config.SeedControlPlaneEndpointsFromServers()
	// initialize firewall manager
	var err error
	config.FwClose, err = firewall.Init()
	if err != nil {
		slog.Info("failed to intialize firewall: ", "error", err.Error())
	}
	updateConfig := false

	config.SetServerCtx()
	if GUI.RefreshUIAPI != nil {
		GUI.RefreshUIAPI()
	}
	server, serverName := config.ResolveServer(config.CurrServer)
	if server == nil {
		server = &config.Server{}
		server.Stun = true
		server.StunServers = ""
	} else if serverName != config.CurrServer {
		config.CurrServer = serverName
		_ = config.SetCurrServerCtxInFile(serverName)
	}

	if server.Stun && server.StunServers != "" {
		stun.LoadStunServers(server.StunServers)
	} else {
		stun.SetDefaultStunServers()
	}
	// Resolve control-plane IPs while system DNS still works (before exit).
	if server != nil && (server.API != "" || server.Broker != "") {
		if config.RefreshControlPlaneEndpoints(server) {
			_ = config.WriteServerConfig()
		}
	}
	netclientCfg := config.Netclient()

	err = dns.Init()
	if err != nil {
		logger.Log(0, "error initializing dns manager:", err.Error())
	}
	slog.Info("configuring netmaker wireguard interface")
	var pullresp models.HostPull
	var pullErr error
	// Partial Desktop entries (POST /server) have API but are not enrolled —
	// skip Pull until register/login sets Server and/or TenantID.
	if config.IsRegistered() && server != nil && server.API != "" {
		// refresh=true: recompute host peer cache on startup.
		// reset_failovered=false: keep existing auto-relay peer connections
		// (explicit clear via pull --reset-connections / tray Sync).
		pullresp, _, _, pullErr = Pull(false, false, true)
		if pullErr != nil {
			slog.Error("fail to pull config from server", "error", pullErr.Error())
		}
	}
	slog.Debug("startGoRoutines: after Pull",
		"ListenPort", netclientCfg.ListenPort,
		"pullErr", pullErr)

	if !netclientCfg.IsStaticPort {
		slog.Debug("startGoRoutines: before GetFreePort",
			"ListenPort", netclientCfg.ListenPort,
			"IsStaticPort", netclientCfg.IsStaticPort,
			"portFree", ncutils.IsPortFree(netclientCfg.ListenPort))
		// After iface recreate, prefer the configured port (GetFreePort waits for release).
		if freeport, err := ncutils.GetFreePort(ncutils.NetclientDefaultPort, netclientCfg.ListenPort, false); err != nil {
			slog.Debug("startGoRoutines: GetFreePort error", "error", err)
			slog.Warn("no free ports available for use by netclient", "error", err.Error())
		} else if freeport != netclientCfg.ListenPort {
			slog.Debug("startGoRoutines: PORT CHANGED",
				"old", netclientCfg.ListenPort, "new", freeport)
			slog.Info("port has changed", "old port", netclientCfg.ListenPort, "new port", freeport)
			netclientCfg.ListenPort = freeport
			updateConfig = true
		} else {
			slog.Debug("startGoRoutines: keeping ListenPort", "ListenPort", netclientCfg.ListenPort)
		}
	} else {
		slog.Debug("startGoRoutines: IsStaticPort=true", "ListenPort", netclientCfg.ListenPort)
		netclientCfg.WgPublicListenPort = netclientCfg.ListenPort
		config.WgPublicListenPort = netclientCfg.ListenPort
		updateConfig = true
	}

	// Hole punch only when at least one of endpoint/port is dynamic. Apply STUN
	// results independently: static endpoint keeps configured IPs; static port
	// keeps ListenPort as the public port (already set above).
	// Relayed hosts reach peers through the relay, so their own public
	// endpoint is unused: skip STUN and public IP detection.
	relayed := isRelayedOnSingleNetwork()
	needEndpointUpdate := !netclientCfg.IsStatic && !relayed
	needPortUpdate := !netclientCfg.IsStaticPort && !relayed
	if relayed {
		slog.Info("host is relayed, skipping stun and public ip detection")
		if netclientCfg.EndpointIP != nil {
			config.HostPublicIP = netclientCfg.EndpointIP
		}
		if netclientCfg.EndpointIPv6 != nil {
			config.HostPublicIP6 = netclientCfg.EndpointIPv6
		}
	}
	if needEndpointUpdate || needPortUpdate {
		pubIP4, pubPort4, natType4 := holePunchWgPort(4, netclientCfg.ListenPort)
		pubIP6, pubPort6, natType6 := holePunchWgPort(6, netclientCfg.ListenPort)

		if needPortUpdate {
			if pubPort4 != 0 {
				config.WgPublicListenPort = pubPort4
				config.HostNatType = natType4
			} else if pubPort6 != 0 {
				config.WgPublicListenPort = pubPort6
				config.HostNatType = natType6
			}
			slog.Info("wireguard public listen port: ", "port", config.WgPublicListenPort)
			if config.WgPublicListenPort != 0 && netclientCfg.WgPublicListenPort != config.WgPublicListenPort {
				netclientCfg.WgPublicListenPort = config.WgPublicListenPort
				updateConfig = true
			}
		}

		if needEndpointUpdate {
			config.HostPublicIP = pubIP4
			if config.HostPublicIP != nil && !config.HostPublicIP.IsUnspecified() {
				netclientCfg.EndpointIP = config.HostPublicIP
				updateConfig = true
			} else {
				slog.Warn("GetPublicIPv4 error:", "Warn", "no ipv4 found")
				if netclientCfg.EndpointIP != nil {
					config.HostPublicIP = netclientCfg.EndpointIP
					slog.Info("seeded HostPublicIP from stored endpoint", "ip", netclientCfg.EndpointIP)
				}
			}
			if netclientCfg.NatType == "" && config.HostNatType != "" {
				netclientCfg.NatType = config.HostNatType
				updateConfig = true
			} else if netclientCfg.NatType == "" && natType4 != "" {
				netclientCfg.NatType = natType4
				config.HostNatType = natType4
				updateConfig = true
			}
			if pubIP6 != nil && pubIP6.To4() == nil && !pubIP6.IsUnspecified() {
				netclientCfg.EndpointIPv6 = pubIP6
				config.HostPublicIP6 = pubIP6
				if config.HostPublicIP == nil && needPortUpdate && pubPort6 != 0 {
					config.WgPublicListenPort = pubPort6
					config.HostNatType = natType6
					if netclientCfg.WgPublicListenPort != config.WgPublicListenPort {
						netclientCfg.WgPublicListenPort = config.WgPublicListenPort
					}
				}
				updateConfig = true
			} else {
				slog.Warn("GetPublicIPv6 Warn: ", "Warn", "no ipv6 found")
				if netclientCfg.EndpointIPv6 != nil {
					config.HostPublicIP6 = netclientCfg.EndpointIPv6
					slog.Info("seeded HostPublicIP6 from stored endpoint", "ip", netclientCfg.EndpointIPv6)
				}
			}
		} else {
			// Endpoint is static: seed in-memory public IPs from configured endpoints
			// so other paths (check-in, metrics) still see the admin-set values.
			if netclientCfg.EndpointIP != nil {
				config.HostPublicIP = netclientCfg.EndpointIP
			}
			if netclientCfg.EndpointIPv6 != nil {
				config.HostPublicIP6 = netclientCfg.EndpointIPv6
			}
		}
	}

	originalDefaultGwIP, err := wireguard.GetDefaultGatewayIp()
	if err == nil && originalDefaultGwIP != nil && (netclientCfg.CurrGwNmIP == nil || !netclientCfg.CurrGwNmIP.Equal(originalDefaultGwIP)) {
		netclientCfg.OriginalDefaultGatewayIp = originalDefaultGwIP
		updateConfig = true
	}
	if originalDefaultGwIP6, err := wireguard.GetDefaultGatewayIp6(); err == nil && len(originalDefaultGwIP6) > 0 {
		// Only persist a real underlay IPv6 gateway, not the netmaker overlay nexthop.
		if len(netclientCfg.CurrGwNmIP6) == 0 || !netclientCfg.CurrGwNmIP6.Equal(originalDefaultGwIP6) {
			netclientCfg.OriginalDefaultGatewayIp6 = originalDefaultGwIP6
			updateConfig = true
		}
	}

	if updateConfig {
		config.UpdateNetclient(*netclientCfg)
		if err := config.WriteNetclientConfig(); err != nil {
			slog.Warn("error writing endpoint/port netclient config file", "error", err)
		}
	}

	initTCPUplinkContext(ctx)
	if pullErr == nil {
		proxyuplink.UpdatePeerIDs(pullresp.PeerIDs)
	}
	_ = prepareTCPUplinkWireGuard(false)

	// Re-apply last connected networks after Pull so logout-cleared server
	// state does not keep the iface down across reboot / daemon reset.
	// Headless startup has no desktop session and does nothing here.
	callApplyStartupConnections()
	if server != nil && server.API != "" {
		pullresp, pullErr = callRefreshHostPullAfterReconnect(pullresp, pullErr)
		if pullErr != nil {
			slog.Error("fail to refresh config after reconnect", "error", pullErr.Error())
		}
	}

	nc := wireguard.NewNCIface(netclientCfg, config.GetNodes())
	if err := nc.Create(); err != nil {
		slog.Error("error creating netclient interface", "error", err)
	}
	if err := nc.Configure(); err != nil {
		slog.Error("error configuring netclient interface", "error", err)
	}
	if nc := config.Netclient(); nc != nil && nc.EnablePQC {
		initPQCManager(ctx)
	}
	wireguard.SetPeers(true)
	if config.AnyNodeConnected() {
		if len(pullresp.EgressRoutes) > 0 {
			wireguard.SetEgressRoutes(pullresp.EgressRoutes)
			wireguard.SetEgressRoutesInCache(pullresp.EgressRoutes)
		} else {
			wireguard.RemoveEgressRoutes()
		}
		applyInternetGwAfterReconnect(pullresp, pullErr)
	} else {
		wireguard.RemoveEgressRoutes()
		restoreInternetGwAndDNS()
	}
	setAutoRelayNodes(pullresp.AutoRelayNodes, pullresp.GwNodes, pullresp.Nodes)
	if pullErr == nil && pullresp.ServerConfig.EndpointDetection {
		go handleEndpointDetection(pullresp.Peers, pullresp.HostNetworkInfo)
	} else {
		cache.EndpointCache = sync.Map{}
		cache.SkipEndpointCache = sync.Map{}
	}
	server = config.GetServer(config.CurrServer)
	// GetServer is non-nil for Desktop partial Settings entries; require
	// enrollment (Server and/or TenantID) before MQTT/check-in/mqFallback.
	if server == nil || !config.IsRegisteredToServer(config.CurrServer) {
		if server == nil {
			slog.Info("no server configured; skipping daemon network routines")
		} else {
			slog.Info("server not enrolled; skipping daemon network routines", "server", config.CurrServer)
		}
		return cancel
	}
	logger.Log(1, "started daemon for server ", server.Name)
	slog.Debug("daemon calling reconcileTCPUplink", "pullErr", pullErr)
	if pullErr == nil {
		reconcileTCPUplink(server, pullresp.PeerIDs)
	} else {
		reconcileTCPUplink(server, nil)
	}
	if proxyuplink.ActiveServer() != nil {
		proxyuplink.RefreshTCPPeerRoutes()
	}

	wg.Add(1)
	go messageQueue(ctx, wg, server)
	wg.Add(1)
	go Checkin(ctx, wg)
	networking.InitialiseIfaceMetricsServer(ctx, wg)
	slog.Debug("[pqc] daemon starting PQC init")
	initPQCManager(ctx)
	wg.Add(1)
	go watchPeerConnections(ctx, wg)
	if server.IsPro {
		wg.Add(1)
		go wireguard.StartEgressHAFailOverThread(ctx, wg)
	}
	wg.Add(1)
	go mqFallback(ctx, wg)
	StartEgressDomainMonitor(ctx, wg)

	if len(pullresp.EgressWithDomains) > 0 {
		syncEgressDomains(pullresp.EgressWithDomains)
	}

	if server.ManageDNS {
		if dns.GetDNSServerInstance().ListenerAddr() == "" {
			dns.GetDNSServerInstance().Start()
		}
	} else {
		dns.GetDNSServerInstance().Stop()
	}
	// Desktop/RAC builds never run the embedded SSH server (all OS).
	if pullresp.Host.ManageSSH && !IsDesktopBuild() {
		if err := sshserver.GetManager().Start(pullresp.AddressIdentityMap, pullresp.SshAuthorizedIdentities); err != nil {
			slog.Error("[sshserver] failed to start", "error", err)
		}
	} else {
		_ = sshserver.GetManager().Stop()
	}
	go func() {
		time.Sleep(time.Second * 45)
		callPublishMetrics(true)
	}()
	go func() {
		resetMu.RLock()
		defer resetMu.RUnlock()
		handleFwUpdate(server.Server, &pullresp.FwUpdate)
	}()
	return cancel
}

// sets up Message Queue and subsribes/publishes updates to/from server
// the client should subscribe to ALL nodes that exist on server locally
func messageQueue(ctx context.Context, wg *sync.WaitGroup, server *config.Server) {
	defer wg.Done()
	slog.Info("netclient message queue started for server:", "server", server.Name)
	err := setupMQTT(server)
	if err != nil {
		slog.Error("unable to connect to broker", "server", server.Broker, "error", err)
		return
	}
	defer func() {
		if Mqclient != nil {
			Mqclient.Disconnect(250)
		}
	}()
	<-ctx.Done()
	slog.Info("shutting down message queue", "server", server.Name)
}

// setupMQTT creates a connection to broker
func setupMQTT(server *config.Server) error {
	opts := mqtt.NewClientOptions()
	opts.AddBroker(server.Broker)
	if server.BrokerType == "emqx" {
		opts.SetUsername(config.Netclient().ID.String())
		opts.SetPassword(config.Netclient().HostPass)
	} else {
		opts.SetUsername(server.MQUserName)
		opts.SetPassword(server.MQPassword)
	}
	opts.SetClientID(logic.RandomString(23))
	opts.SetAutoReconnect(true)
	opts.SetConnectRetry(true)
	opts.SetConnectRetryInterval(time.Second << 2)
	opts.SetKeepAlive(time.Second * 15)
	opts.SetWriteTimeout(time.Minute)
	opts.SetCleanSession(true)
	opts.SetOnConnectHandler(func(client mqtt.Client) {
		slog.Info("mqtt connect handler")
		nodes := config.GetNodes()
		for _, node := range nodes {
			node := node
			setSubscriptions(client, &node)
			setDNSSubscriptions(client, &node, server.Name)
		}
		setHostSubscription(client, server.Name)
		time.Sleep(time.Second * 3)
		checkin()
	})
	opts.SetOrderMatters(false)
	opts.SetResumeSubs(true)
	opts.SetConnectionLostHandler(func(c mqtt.Client, e error) {
		slog.Warn("detected broker connection lost for", "server", server.Broker)
	})
	Mqclient = mqtt.NewClient(opts)
	var connecterr error
	for count := 0; count < 3; count++ {
		connecterr = nil
		if token := Mqclient.Connect(); !token.WaitTimeout(30*time.Second) || token.Error() != nil {
			logger.Log(0, "unable to connect to broker, retrying ...")
			if token.Error() == nil {
				connecterr = errors.New("connect timeout")
			} else {
				connecterr = token.Error()
			}
		}
	}
	if connecterr != nil {
		slog.Error("unable to connect to broker", "server", server.Broker, "error", connecterr)
		return connecterr
	}
	if err := PublishHostUpdate(server.Name, models.Acknowledgement); err != nil {
		slog.Error("failed to send initial ACK to server", "server", server.Name, "error", err)
	} else {
		slog.Info("successfully requested ACK on server", "server", server.Name)
	}
	return nil
}

// setHostSubscription sets MQ client subscriptions for host
// should be called for each server host is registered on.
func setHostSubscription(client mqtt.Client, server string) {
	hostID := config.Netclient().ID
	server = config.NormalizeServerHost(server)
	peerTopic := fmt.Sprintf("peers/host/%s/%s", hostID.String(), server)
	slog.Info("subscribing to host updates for", "host", hostID, "server", server)
	slog.Debug("subscribing to host peer updates", "host", hostID, "server", server, "topic", peerTopic)
	if token := client.Subscribe(peerTopic, 0, mqtt.MessageHandler(HostPeerUpdate)); token.Wait() && token.Error() != nil {
		slog.Error("unable to subscribe to host peer updates", "host", hostID, "server", server, "error", token.Error())
		return
	}
	slog.Info("subscribing to host updates for", "host", hostID, "server", server)
	if token := client.Subscribe(fmt.Sprintf("host/update/%s/%s", hostID.String(), server), 0, mqtt.MessageHandler(HostUpdate)); token.Wait() && token.Error() != nil {
		slog.Error("unable to subscribe to host updates", "host", hostID, "server", server, "error", token.Error())
		return
	}

}

// setSubcriptions sets MQ client subscriptions for a specific node config
// should be called for each node belonging to a given server
func setSubscriptions(client mqtt.Client, node *config.Node) {
	if token := client.Subscribe(fmt.Sprintf("node/update/%s/%s", node.Network, node.ID), 0, mqtt.MessageHandler(NodeUpdate)); token.WaitTimeout(MQ_TIMEOUT*time.Second) && token.Error() != nil {
		if token.Error() == nil {
			slog.Error("unable to subscribe to updates for node ", "node", node.ID, "error", "connection timeout")
		} else {
			slog.Error("unable to subscribe to updates for node ", "node", node.ID, "error", token.Error())
		}
		return
	}
	slog.Info("subscribed to updates for node", "node", node.ID, "network", node.Network)
}

// setDNSSubscriptions sets MQ client subscriptions for a specific node config
// should be called for each node belonging to a given server
func setDNSSubscriptions(client mqtt.Client, node *config.Node, server string) {
	server = config.NormalizeServerHost(server)
	if token := client.Subscribe(fmt.Sprintf("host/dns/sync/%s/%s", node.Network, server), 0, mqtt.MessageHandler(DNSSync)); token.WaitTimeout(MQ_TIMEOUT*time.Second) && token.Error() != nil {
		if token.Error() == nil {
			slog.Error("unable to subscribe to DNS sync for node ", "node", node.ID, "error", "connection timeout")
		} else {
			slog.Error("unable to subscribe to DNS sync for node ", "node", node.ID, "error", token.Error())
		}
		return
	}
	slog.Info("subscribed to DNS sync for node", "node", node.ID, "network", node.Network)
}

func unzipPayload(data []byte) (resData []byte, err error) {
	b := bytes.NewBuffer(data)

	var r io.Reader
	r, err = gzip.NewReader(b)
	if err != nil {
		return
	}

	var resB bytes.Buffer
	_, err = resB.ReadFrom(r)
	if err != nil {
		return
	}

	resData = resB.Bytes()

	return
}

func decryptMsg(serverName string, msg []byte) ([]byte, error) {
	if len(msg) <= 24 { // make sure message is of appropriate length
		return nil, fmt.Errorf("received invalid message from broker %v", msg)
	}
	host := config.Netclient()
	// setup the keys
	diskKey, err := ncutils.ConvertBytesToKey(host.TrafficKeyPrivate)
	if err != nil {
		return nil, err
	}

	server := config.GetServer(serverName)
	if server == nil {
		return nil, errors.New("nil server for " + serverName)
	}
	serverPubKey, err := ncutils.ConvertBytesToKey(server.TrafficKey)
	if err != nil {
		return nil, err
	}
	return DeChunk(msg, serverPubKey, diskKey)
}

func decryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	// Create AES block cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// Create GCM (Galois/Counter Mode) cipher
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Separate nonce and ciphertext
	nonceSize := aesGCM.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short: %d bytes", len(ciphertext))
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	// Decrypt the data
	plaintext, err := aesGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// deriveTrafficKey computes the AES-256 key shared with server, derived via
// ECDH between this host's private traffic key and the server's public one.
func deriveTrafficKey(server *config.Server) ([]byte, error) {
	hostPrivKey, err := ncutils.ConvertBytesToKey(config.Netclient().TrafficKeyPrivate)
	if err != nil {
		return nil, err
	}
	serverPubKey, err := ncutils.ConvertBytesToKey(server.TrafficKey)
	if err != nil {
		return nil, err
	}
	return DeriveSharedKey(hostPrivKey, serverPubKey)
}

// decryptServerMsg decrypts a message published by serverName, trying each
// scheme the server may have used to encrypt it, newest first:
//  0. AES-GCM with a hybrid X25519 + ML-KEM key. Once the server has confirmed
//     the ML-KEM exchange this is the only scheme accepted.
//  1. AES-GCM with a key derived via ECDH (current servers).
//  2. AES-GCM with the host's raw public key as the key (servers on
//     v0.30.0-v1.7.x only). The "key" is public, so this scheme gives no
//     authenticity: anyone who knows the host's public traffic key can forge
//     a message the host would accept as coming from the server. It is
//     therefore only tried when the stored server version is known to be
//     below v1.8.0; v1.8.0+ servers always use scheme 1 for v1.8.0+ hosts.
//  3. The original nacl-box/chunk scheme (servers older than v0.30.0).
//
// AES-GCM's authentication tag makes a wrong-key attempt fail cleanly rather
// than returning garbage, so trying schemes in order is safe.
func decryptServerMsg(serverName string, payload []byte) ([]byte, error) {
	server := config.GetServer(serverName)
	if server == nil {
		return nil, fmt.Errorf("server config is nil for %s", serverName)
	}

	if server.HybridSecret != nil {
		hybridKey, err := deriveHybridTrafficKey(server, nmncutils.HybridServerToHost)
		if err == nil {
			var data []byte
			if data, err = decryptAESGCM(hybridKey[:], payload); err == nil {
				return unzipPayload(data)
			}
		}
		if usesHybridTrafficKey(server) {
			return nil, fmt.Errorf("could not decrypt message with hybrid traffic key: %w", err)
		}
	}

	key, keyErr := deriveTrafficKey(server)
	if keyErr != nil {
		slog.Warn("could not derive ECDH traffic key, falling back to legacy decrypt schemes", "server", serverName, "error", keyErr)
	} else if data, err := decryptAESGCM(key, payload); err == nil {
		return unzipPayload(data)
	}

	if serverUsesLegacyPublicKeyScheme(server) {
		trafficKeyPublic := config.Netclient().TrafficKeyPublic
		if len(trafficKeyPublic) < 32 {
			slog.Warn("traffic public key is too short to use for legacy decrypt", "length", len(trafficKeyPublic))
		} else if data, err := decryptAESGCM(trafficKeyPublic[0:32], payload); err == nil {
			slog.Debug("decrypted server message with legacy public-key-as-AES-key scheme; server has not upgraded past the vulnerable v0.30.0-v1.7.x scheme", "server", serverName)
			return unzipPayload(data)
		}
	}

	return decryptMsg(serverName, payload)
}

// serverUsesLegacyPublicKeyScheme reports whether server is known to be a
// pre-v1.8.0 server, the only ones that encrypt with the host's public key.
// An unknown or unparsable version fails closed. The stored version cannot be
// lowered by a forged message, since accepting one would itself require this
// scheme.
func serverUsesLegacyPublicKeyScheme(server *config.Server) bool {
	if server.Version == "" {
		return false
	}
	legacy, err := versionLessThan(server.Version, "v1.8.0")
	if err != nil {
		return false
	}
	return legacy
}

func read(network, which string) string {
	val, isok := messageCache.Load(fmt.Sprintf("%s%s", network, which))
	if isok {
		var readMessage = val.(cachedMessage) // fetch current cached message
		if readMessage.LastSeen.IsZero() {
			return ""
		}
		if time.Now().After(readMessage.LastSeen.Add(time.Hour * 24)) { // check if message has been there over a minute
			messageCache.Delete(fmt.Sprintf("%s%s", network, which)) // remove old message if expired
			return ""
		}
		return readMessage.Message // return current message if not expired
	}
	return ""
}

func insert(network, which, cache string) {
	var newMessage = cachedMessage{
		Message:  cache,
		LastSeen: time.Now(),
	}
	messageCache.Store(fmt.Sprintf("%s%s", network, which), newMessage)
}

// on a delete usually, pass in the nodecfg to unsubscribe client broker communications
// for the node in nodeCfg
func unsubscribeNode(client mqtt.Client, node *config.Node) {
	var ok = true
	if token := client.Unsubscribe(fmt.Sprintf("node/update/%s/%s", node.Network, node.ID)); token.WaitTimeout(MQ_TIMEOUT*time.Second) && token.Error() != nil {
		if token.Error() == nil {
			slog.Error("unable to unsubscribe from updates for node ", "node", node.ID, "error", "connection timeout")
		} else {
			slog.Error("unable to unsubscribe from updates for node ", "node", node.ID, "error", token.Error())
		}
		ok = false
	} // peer updates belong to host now

	if token := client.Unsubscribe(fmt.Sprintf("host/dns/sync/%s", node.Network)); token.WaitTimeout(MQ_TIMEOUT*time.Second) && token.Error() != nil {
		if token.Error() == nil {
			slog.Error("unable to unsubscribe from DNS sync for node ", "node", node.ID, "error", "connection timeout")
		} else {
			slog.Error("unable to unsubscribe from DNS sync for node ", "node", node.ID, "error", token.Error())
		}
		ok = false
	}

	if ok {
		slog.Info("unsubscribed from updates for node", "node", node.ID, "network", node.Network)
	}
}

// unsubscribe client broker communications for host topics
func unsubscribeHost(client mqtt.Client, server string) {
	hostID := config.Netclient().ID
	slog.Info("removing subscription for host peer updates", "host", hostID, "server", server)
	if token := client.Unsubscribe(fmt.Sprintf("peers/host/%s/%s", hostID.String(), server)); token.WaitTimeout(MQ_TIMEOUT*time.Second) && token.Error() != nil {
		slog.Error("unable to unsubscribe from host peer updates", "host", hostID, "server", server, "error", token.Error())
		return
	}
	slog.Info("removing subscription for host updates", "host", hostID, "server", server)
	if token := client.Unsubscribe(fmt.Sprintf("host/update/%s/%s", hostID.String(), server)); token.WaitTimeout(MQ_TIMEOUT*time.Second) && token.Error() != nil {
		slog.Error("unable to unsubscribe from host updates", "host", hostID, "server", server, "error", token.Error)
		return
	}
}

// UpdateKeys -- updates private key and returns new publickey
func UpdateKeys() error {
	var err error
	slog.Info("received message to update wireguard keys")
	host := config.Netclient()
	host.PrivateKey, err = wgtypes.GeneratePrivateKey()
	if err != nil {
		slog.Error("error generating privatekey ", "error", err)
		return err
	}
	host.PublicKey = schema.WgKey{
		Key: host.PrivateKey.PublicKey(),
	}
	if err := config.WriteNetclientConfig(); err != nil {
		slog.Error("error saving netclient config:", "error", err)
	}
	PublishHostUpdate(config.CurrServer, models.UpdateHost)
	daemon.Restart()
	return nil
}

func publicIPForProto(ip net.IP, proto int) net.IP {
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	if proto == 4 {
		return ip.To4()
	}
	// IPv4 addresses have a non-nil To4(); real IPv6 does not.
	if ip.To4() != nil {
		return nil
	}
	return ip
}

// isRelayedOnSingleNetwork returns true when the host is connected to exactly one network
// and its node in that network is relayed.
func isRelayedOnSingleNetwork() bool {
	active := config.GetConnectedNodes()
	return len(active) == 1 && active[0].IsRelayed && active[0].RelayedBy != ""
}

func holePunchWgPort(proto, portToStun int) (pubIP net.IP, pubPort int, natType string) {
	defer func() {
		//ncutils.TraceCaller()
		slog.Debug("holePunchWgPort", "proto", proto, "PortToStun", portToStun, "PubIP", pubIP.String(), "PubPort", pubPort, "NatType", natType)
	}()
	server := config.GetServer(config.CurrServer)
	if server == nil {
		server = &config.Server{}
		server.Stun = true
		stun.SetDefaultStunServers()
	}
	_, ipErr := GetPublicIP(uint(proto))
	if ipErr != nil {
		return
	}
	if server.Stun {
		pubIP, pubPort, natType = stun.HolePunch(portToStun, proto)
	} else {
		pubIP, _ = GetPublicIP(uint(proto))
		pubPort = config.Netclient().ListenPort
		natType = "public"
	}
	if pubIP == nil || pubIP.IsUnspecified() { // if stun has failed fallback to ip service to get publicIP
		publicIP, err := GetPublicIP(uint(proto))
		if err != nil {
			slog.Warn("failed to get publicIP", "error", err)
			return
		}
		pubIP = publicIP
		pubPort = portToStun
	}
	pubIP = publicIPForProto(pubIP, proto)
	if pubIP == nil {
		pubPort = 0
	}
	return
}

func GetPublicIP(proto uint) (net.IP, error) {
	// Create the default consensus,
	// using the default configuration and no logger.
	consensus := externalip.NewConsensus(&externalip.ConsensusConfig{
		Timeout: time.Second * 10,
	}, nil)
	consensus.AddVoter(externalip.NewHTTPSource("https://icanhazip.com/"), 3)
	consensus.AddVoter(externalip.NewHTTPSource("https://ifconfig.me/ip"), 3)
	consensus.AddVoter(externalip.NewHTTPSource("https://myexternalip.com/raw"), 3)
	// By default Ipv4 or Ipv6 is returned,
	// use the function below to limit yourself to IPv4,
	// or pass in `6` instead to limit yourself to IPv6.
	consensus.UseIPProtocol(proto)
	// Get your IP,
	return consensus.ExternalIP()
}
