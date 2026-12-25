package functions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/cache"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/dns"
	"github.com/gravitl/netclient/firewall"
	"github.com/gravitl/netclient/flow"
	"github.com/gravitl/netclient/internal/proxyuplink"
	"github.com/gravitl/netclient/metrics"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/networking"
	"github.com/gravitl/netclient/pqc"
	"github.com/gravitl/netclient/sshserver"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/gravitl/netmaker/scope"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// MQTimeout - time out for mqtt connections
const MQTimeout = 30

// All -- mqtt message hander for all ('#') topics
var All mqtt.MessageHandler = func(client mqtt.Client, msg mqtt.Message) {
	slog.Info("default message handler -- received message but not handling", "topic", msg.Topic())
}

var mNMutex = sync.Mutex{}  // used to mutex functions of the interface
var upgMutex = sync.Mutex{} // used to mutex functions of upgrade

var useVersion = UseVersion
var hardRestart = daemon.HardRestart

// NodeUpdate -- mqtt message handler for /update/<NodeID> topic
func NodeUpdate(client mqtt.Client, msg mqtt.Message) {
	resetMu.RLock()
	defer resetMu.RUnlock()
	if len(msg.Payload()) == 0 {
		return
	}
	network := parseNetworkFromTopic(msg.Topic())
	slog.Info("processing node update for network", "network", network)
	node := config.GetNode(network)
	server := config.GetServer(node.Server)
	if server == nil {
		return
	}
	data, err := decryptServerMsg(server.Name, msg.Payload())
	if err != nil {
		slog.Error("error decrypting message", "error", err)
		return
	}

	serverNode := models.Node{}
	if err = json.Unmarshal([]byte(data), &serverNode); err != nil {
		slog.Error("error unmarshalling node update data", "error", err)
		return
	}
	newNode := config.Node{}
	newNode.CommonNode = serverNode.CommonNode

	// see if cache hit, if so skip
	var currentMessage = read(newNode.Network, lastNodeUpdate)
	if currentMessage == string(data) {
		slog.Info("cache hit on node update ... skipping")
		return
	}
	insert(newNode.Network, lastNodeUpdate, string(data)) // store new message in cache
	slog.Info("received node update", "node", newNode.ID, "network", newNode.Network)
	// check if interface needs to delta
	ifaceDelta := wireguard.IfaceDelta(&node, &newNode)
	//nodeCfg.Node = newNode
	switch newNode.Action {
	case schema.NODE_DELETE:
		slog.Info("received delete request for", "node", newNode.ID, "network", newNode.Network)
		unsubscribeNode(client, &newNode)
		if _, err = LeaveNetwork(newNode.Network, true); err != nil {
			if !strings.Contains("rpc error", err.Error()) {
				slog.Error("failed to leave network, please check that local files for network were removed", "network", newNode.Network, "error", err)
				return
			}
		}
		slog.Info("node was deleted", "node", newNode.ID, "network", newNode.Network)
		return
	case schema.NODE_FORCE_UPDATE:
		ifaceDelta = true
	case schema.NODE_NOOP:
	default:
	}
	if ifaceDelta { // if a change caused an ifacedelta we need to notify the server to update the peers
		// Save new config
		newNode.Action = schema.NODE_NOOP
		config.UpdateNodeMap(network, newNode)
		if err := config.WriteNodeConfig(); err != nil {
			slog.Warn("failed to write node config", "error", err)
		}
		nc := wireguard.NewNCIface(config.Netclient(), config.GetNodes())
		if err := nc.Configure(); err != nil {
			slog.Error("could not configure netmaker interface", "error", err)
			return
		}
		wireguard.SetRoutesFromCache()
		time.Sleep(time.Second)
		wireguard.ReapplyInternetGwAfterIfaceRecreate()
		dns.ReconfigureNow(server)

		doneErr := publishSignal(&newNode, DONE)
		if doneErr != nil {
			slog.Warn("could not notify server to update peers after interface change", "network:", newNode.Network, "error", doneErr)
		} else {
			slog.Info("signalled finished interface update to server", "network", newNode.Network)
		}
	}
}

// DNSSync -- mqtt message handler for host/dns/sync/<network id> topic
func DNSSync(client mqtt.Client, msg mqtt.Message) {
	resetMu.RLock()
	defer resetMu.RUnlock()
	if len(msg.Payload()) == 0 {
		return
	}
	network := parseServerFromTopic(msg.Topic())

	var dnsEntries []models.DNSEntry
	err := json.Unmarshal([]byte(msg.Payload()), &dnsEntries)
	if err != nil {
		slog.Error("error unmarshalling DNS data", "error", err)
		return
	}

	if len(dnsEntries) > 0 {
		err = dns.SyncDNS(network, dnsEntries)
		if err != nil {
			slog.Error("synchronize DNS error ", "error", err.Error())
		}
	}
}

// HostPeerUpdate - mq handler for host peer update peers/host/<HOSTID>/<SERVERNAME>
func HostPeerUpdate(client mqtt.Client, msg mqtt.Message) {
	resetMu.RLock()
	// A hard restart stops the daemon through the service manager, which a reset waiting for the write lock would hold off, so the read lock is given up first; under OpenRC it is a SIGHUP to this process and the handler returns right after it.
	releaseResetLock := sync.OnceFunc(resetMu.RUnlock)
	defer releaseResetLock()
	slog.Debug("received host peer update", "topic", msg.Topic())
	var peerUpdate models.HostPeerUpdate
	var err error
	if len(msg.Payload()) == 0 {
		return
	}
	if len(config.GetNodes()) == 0 {
		slog.Info("skipping unwanted peer update, no nodes exist")
		return
	}
	serverName := parseServerFromTopic(msg.Topic())
	// Desktop only: after Switch Tenant / POST /server, CurrServer is already the
	// destination while the old MQTT session may still deliver until in-process
	// reset. Applying that node map resurrects previous-tenant networks in the GUI.
	// Headless may still process multi-server peer topics; do not gate it here.
	if IsDesktopBuild() {
		if curr := config.CurrServer; curr != "" && serverName != curr {
			slog.Info("skipping peer update for non-current server",
				"server", serverName, "curr", curr)
			return
		}
	}
	server := config.GetServer(serverName)
	if server == nil {
		slog.Error("server not found in config", "server", serverName)
		return
	}
	slog.Info("processing peer update for server", "server", serverName)
	data, err := decryptServerMsg(server.Name, msg.Payload())
	if err != nil {
		slog.Error("error decrypting message", "error", err)
		return
	}

	err = json.Unmarshal([]byte(data), &peerUpdate)
	if err != nil {
		slog.Error("error unmarshalling peer data", "error", err)
		return
	}
	if peerUpdate.ServerConfig.PeerConnectionCheckInterval != "" &&
		peerUpdate.ServerConfig.PeerConnectionCheckInterval != server.PeerConnectionCheckInterval {
		sec, err := strconv.Atoi(peerUpdate.ServerConfig.PeerConnectionCheckInterval)
		if err == nil && sec > 0 {
			networking.PeerConnectionCheckInterval = time.Duration(sec) * time.Second
		}
	}
	if autoRelayConnTicker != nil {
		autoRelayConnTicker.Reset(networking.PeerConnectionCheckInterval)
	}
	if wireguard.HaEgressTicker != nil {
		wireguard.HaEgressTicker.Reset(wireguard.HaEgressCheckInterval)
	}
	if peerUpdate.ServerVersion != config.Version {
		slog.Warn("server/client version mismatch", "server", peerUpdate.ServerVersion, "client", config.Version)
		vlt, err := versionLessThan(config.Version, peerUpdate.ServerVersion)
		if err != nil {
			slog.Error("error checking version less than", "error", err)
			return
		}
		if vlt && peerUpdate.Host.AutoUpdate {
			slog.Info("updating client to server's version", "version", peerUpdate.ServerVersion)
			upgMutex.Lock()
			skip, err := useVersion(peerUpdate.ServerVersion, false)
			if skip {
				slog.Warn("skipping auto-upgrade inside container, update the container image instead", "version", peerUpdate.ServerVersion)
			} else if err != nil {
				slog.Error("error updating client to server's version", "error", err)
			} else {
				slog.Info("updated client to server's version", "version", peerUpdate.ServerVersion)
				releaseResetLock()
				if err := hardRestart(); err == nil {
					upgMutex.Unlock()
					return
				}
			}
			upgMutex.Unlock()
		}
	}
	saveServerConfig := false
	if peerUpdate.ServerConfig.TenantID != "" && peerUpdate.ServerConfig.TenantID != server.TenantID &&
		peerUpdate.Host.ID == config.Netclient().ID {
		slog.Info("tenant id changed by server", "from", server.TenantID, "to", peerUpdate.ServerConfig.TenantID)
		server.TenantID = peerUpdate.ServerConfig.TenantID
		saveServerConfig = true
		config.SyncTenantID(peerUpdate.Host.ID, peerUpdate.ServerConfig.TenantID)
	}
	if peerUpdate.ServerVersion != server.Version {
		slog.Info("updating server version", "server", serverName, "version", peerUpdate.ServerVersion)
		server.Version = peerUpdate.ServerVersion
		config.WriteServerConfig()
	}
	if peerUpdate.MetricsPort != 0 && peerUpdate.MetricsPort != server.MetricsPort {
		logger.Log(0, fmt.Sprintf("restart trigger: peer update metrics port %d -> %d", server.MetricsPort, peerUpdate.MetricsPort))
		server.MetricsPort = peerUpdate.MetricsPort
		config.WriteServerConfig()
		daemon.Restart()
	}
	if peerUpdate.MetricInterval != server.MetricInterval {
		i, err := strconv.Atoi(peerUpdate.MetricInterval)
		if err == nil {
			metricTicker.Reset(time.Minute * time.Duration(i))
		}
		server.MetricInterval = peerUpdate.MetricInterval
	}
	if peerUpdate.IPDetectionInterval != 0 && peerUpdate.IPDetectionInterval != server.IPDetectionInterval {
		ipTicker.Reset(time.Second * time.Duration(peerUpdate.IPDetectionInterval))
		server.IPDetectionInterval = peerUpdate.IPDetectionInterval
		saveServerConfig = true
	}
	if !peerUpdate.ServerConfig.EndpointDetection {
		cache.EndpointCache.Clear()
		cache.SkipEndpointCache.Clear()
	}
	config.UpdateHostPeers(peerUpdate.Peers)
	if len(peerUpdate.Nodes) > 0 {
		slog.Debug("peer update syncing nodes",
			"server", serverName,
			"peer_nodes", debugServerNodeSummary(peerUpdate.Nodes),
			"peers", len(peerUpdate.Peers),
			"replace_peers", peerUpdate.ReplacePeers,
			"local_before", debugLocalNodeSummary())
		PreserveConnectionsAfterSync(peerUpdate.Nodes)
		_ = config.WriteNodeConfig()
		slog.Debug("peer update after node sync", "local", debugLocalNodeSummary())
	} else {
		slog.Debug("peer update skipping node sync (empty Nodes)",
			"server", serverName,
			"peers", len(peerUpdate.Peers),
			"replace_peers", peerUpdate.ReplacePeers,
			"local", debugLocalNodeSummary())
	}
	// Nodes can land here after the interface was already built without them,
	// leaving it unaddressed. Repair before peers and exit routes go on.
	ifaceRepaired := wireguard.EnsureNodeAddrs()
	wireguard.ClearEndpointCachesForRemovedPeers(peerUpdate.Peers)
	proxyuplink.UpdatePeerIDs(peerUpdate.PeerIDs)
	config.SetEnablePQC(peerUpdate.Host.EnablePQC)
	if peerUpdate.Host.EnablePQC {
		initPQCManager(context.Background())
	}
	_ = wireguard.SetPeers(peerUpdate.ReplacePeers)
	// Start auto-relay handshake grace as soon as peers hit the device — not
	// after later setAutoRelayNodes / IGW / DNS work, which can add seconds.
	if IsDesktopBuild() {
		scheduleAutoRelayPeerScan()
	}
	if proxyuplink.ActiveServer() != nil {
		proxyuplink.RefreshTCPPeerRoutes()
	}
	// Host carries TCP proxy listen settings; apply before uplink reconcile.
	UpdateHostFromServer(&peerUpdate.Host)
	tcpModeFlipped := maybeRestartForTCPUplink()
	if !tcpModeFlipped {
		reconcileTCPUplink(server, peerUpdate.PeerIDs)
	}
	//setup the default gateway when change_default_gw set to true (after peers
	//are on the interface so IGW monitor can resolve the exit peer).
	// ReplacePeers (e.g. ACL policy changes) forces a reinstall so OS exit routes
	// are restored even if the IGW monitor still reports the same nexthop.
	logIGWDecision("peer-update", peerUpdate.ChangeDefaultGw)
	// Set when this update installs, reinstalls, or removes exit routes.
	// A same-nexthop reinstall still counts: Restore clears CurrGw before Set
	// puts it back, and an in-flight DNS apply can observe that gap (connect
	// does this — it installs the exit, then the follow-up peer update
	// reinstalls it). Pin refresh of an already-current exit does not.
	exitRoutingChanged := false
	if !config.AnyNodeConnected() {
		if len(config.Netclient().CurrGwNmIP) > 0 || len(config.Netclient().CurrGwNmIP6) > 0 {
			logger.Log(0, "tearing down internet gateway (peer-update, no node connected)")
			exitRoutingChanged = true
			if err := wireguard.RestoreInternetGw(); err != nil {
				slog.Error("error restoring default gateway", "error", err.Error())
			}
		}
		wireguard.RemoveEgressRoutes()
		wireguard.SetEgressRoutesInCache([]models.EgressNetworkRoutes{})
	} else if peerUpdate.ChangeDefaultGw {
		gw4, gw6 := wireguard.NormalizeIGWNexthops(peerUpdate.DefaultGwIp, peerUpdate.DefaultGwIp6)
		// Forced refresh (ReplacePeers / iface repair) must reinstall even if the
		// monitor rejected this nexthop — that restarts grace with a clean slate.
		// RejectedIGW only blocks the plain same-nexthop path so periodic peer
		// updates cannot undo a health clear.
		forceIGW := peerUpdate.ReplacePeers || ifaceRepaired
		if !forceIGW && wireguard.GetIGWMonitor().RejectedIGW(gw4, gw6) {
			logger.Log(0, "skipping internet gateway install: monitor rejected this nexthop")
		} else if forceIGW || !wireguard.GetIGWMonitor().IsCurrentIGW(gw4, gw6) {
			// A repaired interface invalidates the monitor's nexthop bookkeeping:
			// exit routes added over an unaddressed interface never took effect.
			igw, ok := wireguard.FindInternetGwPeer(peerUpdate.Peers, gw4, gw6)
			if !ok {
				slog.Error("internet gateway peer not found in peer update; skipping default gateway setup")
			} else {
				// Only tear down an existing exit before reinstall; a blank
				// Restore here races concurrent DNS Configure (SplitDNS wipe).
				if len(config.Netclient().CurrGwNmIP) > 0 || len(config.Netclient().CurrGwNmIP6) > 0 {
					exitRoutingChanged = true
					_ = wireguard.RestoreInternetGw()
				}
				err = wireguard.SetInternetGw(igw.PublicKey.String(), gw4, gw6)
				if err != nil {
					slog.Error("error setting default gateway", "error", err.Error())
					// Continue applying peers even if IGW setup failed.
				} else {
					exitRoutingChanged = true
					callRememberDesiredWantIGW()
				}
			}
		} else {
			// Exit routes already installed for this nexthop. Refresh LAN pins so
			// newly advertised site-egress and alternate internet-exit peer
			// underlays are not swallowed by 0.0.0.0/0.
			wireguard.RefreshInternetGwHostPins()
		}
	} else if len(config.Netclient().CurrGwNmIP) > 0 || len(config.Netclient().CurrGwNmIP6) > 0 {
		// Server cleared exit-node routing. Normally restore the LAN default —
		// holding a dead exit black-holes traffic. During desktop exit select or
		// session restore, desire still wants an exit and MQTT often publishes
		// ChangeDefaultGw=false mid-window; tearing down there opens a long gap
		// until reconcile re-selects. Defer restore and re-drive selection.
		if callHoldIGWTeardown() {
			logger.Log(0, "deferring internet gateway teardown (peer-update, desktop still wants exit)")
			// Mid-hold reconcile is a no-op; mark so endExitSelect / restore-idle re-drives.
			callNotePendingExitReconcile()
		} else {
			logger.Log(0, "tearing down internet gateway (peer-update, change_default_gw=false)")
			exitRoutingChanged = true
			if err := wireguard.RestoreInternetGw(); err != nil {
				slog.Error("error restoring default gateway", "error", err.Error())
			}
		}
	}
	if config.AnyNodeConnected() && !peerUpdate.ChangeDefaultGw {
		// Desired state may still want an exit the server is not advertising
		// (a re-select lost during session restore). Ask again, rate-limited.
		callReconcileExitIfDesired()
	}
	if config.AnyNodeConnected() {
		if len(peerUpdate.EgressRoutes) > 0 {
			if ifaceRepaired {
				wireguard.InvalidateEgressRouteCache()
			}
			wireguard.SetEgressRoutes(peerUpdate.EgressRoutes)
			wireguard.SetEgressRoutesInCache(peerUpdate.EgressRoutes)
		} else {
			wireguard.RemoveEgressRoutes()
			wireguard.SetEgressRoutesInCache([]models.EgressNetworkRoutes{})
		}
	}
	if peerUpdate.ServerConfig.EndpointDetection {
		go handleEndpointDetection(peerUpdate.Peers, peerUpdate.HostNetworkInfo)
	}
	syncEgressDomains(peerUpdate.EgressWithDomains)
	peerUpdate.DnsNameservers = FilterDnsNameservers(peerUpdate.DnsNameservers)
	dnsChange, dnsChanged := dns.DiffServer(server, peerUpdate.ManageDNS, peerUpdate.DefaultDomain, peerUpdate.NameServers, peerUpdate.DnsNameservers)
	if dnsChanged {
		saveServerConfig = true
	}

	reloadStun := false
	if peerUpdate.Stun != server.Stun {
		logger.Log(0, fmt.Sprintf("restart trigger: peer update stun %t -> %t", server.Stun, peerUpdate.Stun))
		server.Stun = peerUpdate.Stun
		saveServerConfig = true
		reloadStun = true
	}
	if peerUpdate.StunServers != server.StunServers {
		logger.Log(0, fmt.Sprintf("restart trigger: peer update stun servers %q -> %q", server.StunServers, peerUpdate.StunServers))
		server.StunServers = peerUpdate.StunServers
		saveServerConfig = true
		reloadStun = true
	}
	if peerUpdate.ServerConfig.IsPro && !server.IsPro {
		server.IsPro = true
		saveServerConfig = true
	}

	if saveServerConfig {
		config.UpdateServer(serverName, *server)
		_ = config.WriteServerConfig()
	}
	dns.ApplyForUpdate(server, dnsChange, exitRoutingChanged)

	if peerUpdate.Host.EnableFlowLogs {
		_ = flow.GetManager().Start(peerUpdate.AddressIdentityMap)
	} else {
		_ = flow.GetManager().Stop()
	}

	// Desktop/RAC builds never run the embedded SSH server (all OS).
	if peerUpdate.Host.ManageSSH && !IsDesktopBuild() {
		if err := sshserver.GetManager().Start(peerUpdate.AddressIdentityMap, peerUpdate.SshAuthorizedIdentities); err != nil {
			slog.Error("[sshserver] failed to start", "error", err)
		}
	} else {
		_ = sshserver.GetManager().Stop()
	}
	// Apply EnablePQC after UpdateHostFromServer so local config matches the
	// peer update, then (re)start PQC and schedule negotiation.
	slog.Debug("[pqc] host peer update",
		"enable_pqc", peerUpdate.Host.EnablePQC,
		"local", config.Netclient() != nil && config.Netclient().EnablePQC,
		"peers", len(peerUpdate.Peers))
	if peerUpdate.Host.EnablePQC {
		initPQCManager(context.Background())
		notifyPQCPeersUpdated()
	} else if m := pqc.GetManager(); m != nil {
		slog.Debug("[pqc] disabling after peer update")
		m.DisableAndClear(pqc.ReasonDisablePQC)
	}

	if reloadStun {
		_ = daemon.Restart()
	}
	applyAutoRelayThrottleClear(peerUpdate.ClearAutoRelayThrottle, peerUpdate.ClearAutoRelayThrottleHostID)
	setAutoRelayNodes(peerUpdate.AutoRelayNodes, peerUpdate.GwNodes, peerUpdate.Nodes)
	handleFwUpdate(serverName, &peerUpdate.FwUpdate)

	go func() {
		networking.RefreshPeerInfoCache()
		time.Sleep(time.Second * 6)
		callPublishMetrics(true)
	}()
}

// HostUpdate - mq handler for host update host/update/<HOSTID>/<SERVERNAME>
func HostUpdate(client mqtt.Client, msg mqtt.Message) {
	resetMu.RLock()
	// A hard restart stops the daemon through the service manager, which a reset waiting for the write lock would hold off, so the read lock is given up first.
	releaseResetLock := sync.OnceFunc(resetMu.RUnlock)
	defer releaseResetLock()
	var hostUpdate models.HostUpdate
	var err error
	writeToDisk := true
	serverName := parseServerFromTopic(msg.Topic())
	server := config.GetServer(serverName)
	if server == nil {
		slog.Error("server not found in config", "server", serverName)
		return
	}
	if len(msg.Payload()) == 0 {
		return
	}
	data, err := decryptServerMsg(server.Name, msg.Payload())
	if err != nil {
		slog.Error("error decrypting message", "error", err)
		return
	}
	err = json.Unmarshal([]byte(data), &hostUpdate)
	if err != nil {
		slog.Error("error unmarshalling host update data", "error", err)
		return
	}
	slog.Info("processing host update", "server", serverName, "action", hostUpdate.Action)
	var resetInterface, restartDaemon, sendHostUpdate, clearMsg bool
	switch hostUpdate.Action {
	case models.Upgrade:
		clearRetainedMsg(client, msg.Topic())
		cv, sv := config.Version, server.Version
		slog.Info("checking if need to upgrade client to server's version", "", config.Version, "version", server.Version)
		vlt, err := versionLessThan(cv, sv)
		if err == nil {
			// if we have an assertive result, and it's that
			// the client is up-to-date, nothing else to do
			if !vlt {
				slog.Info("no need to upgrade client, version is up-to-date")
				break
			}
		} else {
			// if we have a dubious result, assume that we need to upgrade client,
			// this can occur when using custom client versions not following semver
			slog.Warn("error checking version less than, but will proceed with upgrade", "error", err)
		}
		slog.Info("upgrading client to server's version", "version", sv)
		upgMutex.Lock()
		skip, err := useVersion(sv, false)
		if skip {
			slog.Warn("skipping auto-upgrade inside container, update the container image instead", "version", sv)
		} else if err != nil {
			slog.Error("error updating client to server's version", "error", err)
		} else {
			slog.Info("updated client to server's version", "version", sv)
			releaseResetLock()
			hardRestart()
		}
		upgMutex.Unlock()
	case models.ForceUpgrade:
		clearRetainedMsg(client, msg.Topic())
		slog.Info("force upgrading client to server's version", "version", server.Version)
		upgMutex.Lock()
		skip, err := useVersion(server.Version, false)
		if skip {
			slog.Warn("skipping auto-upgrade inside container, update the container image instead", "version", server.Version)
		} else if err != nil {
			slog.Error("error updating client to server's version", "error", err)
		} else {
			slog.Info("updated client to server's version", "version", server.Version)
			releaseResetLock()
			hardRestart()
		}
		upgMutex.Unlock()
	case models.JoinHostToNetwork:
		slog.Info("received JoinHostToNetwork")
		commonNode := hostUpdate.Node.CommonNode
		nodeCfg := config.Node{
			CommonNode: commonNode,
		}
		config.UpdateNodeMap(hostUpdate.Node.Network, nodeCfg)
		server := config.GetServer(serverName)
		if server == nil {
			return
		}
		server.Nodes[hostUpdate.Node.Network] = true
		config.UpdateServer(serverName, *server)
		config.WriteNodeConfig()
		config.WriteServerConfig()
		Pull(false, false, true)
		if err != nil {
			slog.Error("failed to pull", "error", err)
		}
		slog.Info("added node to network", "network", hostUpdate.Node.Network, "server", serverName)
		clearRetainedMsg(client, msg.Topic()) // clear message before ACK
		if err = PublishHostUpdate(serverName, models.Acknowledgement); err != nil {
			slog.Error("failed to response with ACK to server", "server", serverName, "error", err)
		}
		setSubscriptions(client, &nodeCfg)
		setDNSSubscriptions(client, &nodeCfg, server.Name)
		resetInterface = true
	case models.DeleteHost:
		clearRetainedMsg(client, msg.Topic())
		// Tenant switch / explicit unregister DELETE the host, then MQTT
		// DELETE_HOST can land after the next tenant session is already up.
		// Treating that as a live eviction ForceLogout + wipes the new enrollment.
		if ShouldIgnoreStaleDeleteHost(hostUpdate.Host) {
			slog.Info("ignoring DELETE_HOST after intentional leave/tenant switch",
				"server", serverName,
				"tenant", hostUpdate.Host.TenantID,
				"host", hostUpdate.Host.ID.String())
			writeToDisk = false
			break
		}
		// Different tenant than the active enrollment — stale leave from a prior MSP tenant.
		if nc := config.Netclient(); nc != nil && callIsSessionActive() {
			curTenant := strings.TrimSpace(nc.TenantID)
			msgTenant := strings.TrimSpace(hostUpdate.Host.TenantID)
			if curTenant != "" && msgTenant != "" && curTenant != msgTenant {
				slog.Info("ignoring DELETE_HOST for other tenant",
					"server", serverName, "current", curTenant, "deleted", msgTenant)
				writeToDisk = false
				break
			}
		}
		// Drop Desktop UI login before tearing down host state so the app
		// returns to the login screen. Desktop demotes; headless deletes.
		callForceLogout()
		unsubscribeHost(client, serverName)
		deleteHostCfg(client, serverName)
		config.WriteNetclientConfig()
		config.WriteNodeConfig()
		config.WriteServerConfig()
		config.DeleteClientNodes()
		restartDaemon = true
	case models.HostMqAction("FORCE_LOGOUT"):
		// Account disabled (or admin logout): clear Desktop JWT and disconnect
		// networks. Host stays enrolled so re-enable / re-login can reconnect.
		// Constant is models.ForceLogout once netclient's netmaker dep is bumped.
		clearRetainedMsg(client, msg.Topic())
		callForceLogout()
		writeToDisk = false
	case models.UpdateHost:
		resetInterface, restartDaemon, sendHostUpdate = UpdateHostFromServer(&hostUpdate.Host)
		if sendHostUpdate {
			if err := PublishHostUpdate(config.CurrServer, models.UpdateHost); err != nil {
				slog.Error("could not publish host update", err.Error())
			}
		}
		slog.Debug("[pqc] host update", "enable_pqc", hostUpdate.Host.EnablePQC)
		if hostUpdate.Host.EnablePQC {
			initPQCManager(context.Background())
			notifyPQCPeersUpdated()
		} else if m := pqc.GetManager(); m != nil {
			slog.Debug("[pqc] disabling after host update")
			m.DisableAndClear(pqc.ReasonDisablePQC)
		}
		// Apply TcpProxyEnabled / TcpProxyListenPort without requiring a peer update.
		// Listen-port-only changes reconcile the TCP server; mode flips recreate the WG iface in-process.
		if !maybeRestartForTCPUplink() {
			reconcileTCPUplink(server, nil)
		} else {
			// Mode change already flipped the iface; skip duplicate restart/reset below.
			restartDaemon = false
			resetInterface = false
		}
		clearMsg = true
		writeToDisk = false
	case models.RequestAck:
		clearRetainedMsg(client, msg.Topic()) // clear message before ACK
		if err = PublishHostUpdate(serverName, models.Acknowledgement); err != nil {
			slog.Error("failed to response with ACK to server", "server", serverName, "error", err)
		}
		writeToDisk = false
	case models.SignalHost:
		clearRetainedMsg(client, msg.Topic())
		processPeerSignal(hostUpdate.Signal)
		writeToDisk = false
	case models.UpdateKeys:
		clearRetainedMsg(client, msg.Topic()) // clear message
		UpdateKeys()
		writeToDisk = false
	case models.RequestPull:
		// Login publishes REQ_PULL. Restarting the daemon to perform that pull
		// stops the Windows service and drops the desktop API out from under
		// the GUI. A logged-in desktop session pulls in-process instead.
		// Headless clients keep the restart.
		if callIsSessionActive() {
			logger.Log(0, "host update REQ_PULL: pulling in-process (desktop session)")
			clearRetainedMsg(client, msg.Topic())
			var replacePeers bool
			var err error
			var response models.HostPull
			// Assign into the outer resetInterface — := would shadow it and skip
			// resetInterfaceFunc() after the switch.
			response, resetInterface, replacePeers, err = Pull(false, false, false)
			if err != nil {
				slog.Error("pull failed", "error", err)
			} else {
				mqFallbackPull(response, resetInterface, replacePeers, releaseResetLock)
				// mqFallbackPull already applied resetInterface.
				resetInterface = false
			}
			writeToDisk = false
			break
		}
		clearMsg = true
		restartDaemon = true
		writeToDisk = false
	case models.SignalPull:
		clearRetainedMsg(client, msg.Topic())
		var replacePeers bool
		var err error
		var response models.HostPull
		response, resetInterface, replacePeers, err = Pull(false, false, false)
		if err != nil {
			slog.Error("pull failed", "error", err)
		} else {
			mqFallbackPull(response, resetInterface, replacePeers, releaseResetLock)
			resetInterface = false
		}
		writeToDisk = false
	case models.EgressUpdate:

		slog.Info("processing egress update", "domain", hostUpdate.EgressDomain.Domain)
		go processEgressDomain(hostUpdate.EgressDomain, true)
	case models.CheckAutoAssignGw:
		checkAssignGw(server, hostUpdate.Node)
	case models.CollectMetrics:
		go callPublishMetrics(true)
	default:
		slog.Error("unknown host action", "action", hostUpdate.Action)
		return
	}
	if writeToDisk {
		if err = config.WriteNetclientConfig(); err != nil {
			slog.Error("failed to write host config", "error", err)
			return
		}
	}
	if restartDaemon {
		logger.Log(0, fmt.Sprintf("restart trigger: host update action %v", hostUpdate.Action))
		if clearMsg {
			clearRetainedMsg(client, msg.Topic())
		}
		if err := daemon.Restart(); err != nil {
			slog.Error("failed to restart daemon", "error", err)
		}
		return
	}
	if resetInterface {
		resetInterfaceFunc()
	}
}

func ResetInterface() { resetInterfaceFunc() }

func resetInterfaceFunc() {
	mNMutex.Lock()
	defer mNMutex.Unlock()
	// Hold off IGW health checks: until Configure runs, the device has no peers and
	// the monitor would read that as the exit peer going away.
	defer wireguard.BeginIfaceRebuild()()
	// Drop TCP sessions before recreating userspace WG so clients reconnect cleanly
	// against the new Bind (PrepareUserspaceTeardown alone leaves proxy sessions up).
	StopAllTCPUplink()
	listenPort := 0
	if cfg := config.Netclient(); cfg != nil {
		listenPort = cfg.ListenPort
	}
	nc := wireguard.GetInterface()
	nc.Close()
	if listenPort > 0 && !ncutils.WaitForUDPPortFree(listenPort, 5*time.Second) {
		slog.Warn("WireGuard UDP listen port still busy after reset Close", "port", listenPort)
	}
	nc = wireguard.NewNCIface(config.Netclient(), config.GetNodes())
	nc.Create()
	if err := nc.Configure(); err != nil {
		slog.Error("could not configure netmaker interface", "error", err)
		return
	}
	if err := wireguard.SetPeers(false); err != nil {
		slog.Error("failed to set peers", err)
	}
	reapplyPQCAfterIfaceReset()
	wireguard.SetRoutesFromCache()
	// Closing the iface drops OS exit routes while CurrGw is still set.
	// Put them back before DNS, so the apply sees full vs split correctly.
	wireguard.ReapplyInternetGwAfterIfaceRecreate()

	// No single network owns an iface reset; CurrServer is only the fallback.
	server := config.GetServer(config.CurrServer)
	if server != nil {
		// Close/Create clears SetTCPUplinkServer via PrepareUserspaceTeardown; re-hook and refresh.
		reconcileTCPUplink(server, nil)
	}
	dns.ReconfigureNow(server)
	notifyEgressReset()
}

// notifyEgressReset wakes the egress HA failover loop without waiting for it: the
// channel buffers two values and only Pro servers run the loop.
func notifyEgressReset() {
	select {
	case wireguard.EgressResetCh <- struct{}{}:
	default:
	}
}

// handleEndpointDetection - select best interface for each peer and set it as endpoint
func handleEndpointDetection(peers []wgtypes.PeerConfig, peerInfo models.HostInfoMap) {
	server := config.GetServer(config.CurrServer)
	if server == nil {
		slog.Warn("skipping endpoint detection: server config not found")
		return
	}
	// Exit selected: private LAN probes false-positive peers co-located with the
	// exit (same VPC). Keep server-published underlays for everyone.
	if wireguard.ShouldSkipAllEndpointDetection() {
		slog.Debug("skipping private LAN endpoint detection: internet exit active")
		return
	}
	// Skip IPs covered by peer AllowedIPs OR cached egress CIDRs. Egress OS
	// routes are installed before this runs; without egress CIDRs here, TCP
	// metrics probes succeed through the tunnel and rewrite underlays to VPC
	// LAN IPs (sticky via EndpointCache).
	currentCidrs := wireguard.EndpointDetectionSkipCIDRs(getAllAllowedIPs(peers[:]))
	metricPort := server.MetricsPort
	if metricPort == 0 {
		metricPort = 51821
	}
	for idx := range peers {
		peerPubKey := peers[idx].PublicKey.String()
		if wireguard.ShouldSkipEndpointDetection(peerPubKey) {
			continue
		}
		if wireguard.EndpointDetectedAlready(peerPubKey) {
			continue
		}
		// check if endpoint detection to be skipped for the peer
		if retryCnt, ok := cache.SkipEndpointCache.Load(peerPubKey); ok {
			if retryCnt.(int) > 3 {
				continue
			}
		}
		if peerInfo, ok := peerInfo[peerPubKey]; ok {
			// if peerInfo.IsStatic {
			// 	// peer is a static host shouldn't disturb the configuration set by the user
			// 	continue
			// }
			for i := range peerInfo.Interfaces {
				peerIface := peerInfo.Interfaces[i]
				peerIP := peerIface.Address.IP
				if peerIP == nil {
					continue
				}
				// check to skip bridge network
				if ncutils.IsBridgeNetwork(peerIface.Name) {
					continue
				}
				if strings.Contains(peerIP.String(), "127.0.0.") ||
					peerIP.IsMulticast() ||
					(peerIP.IsLinkLocalUnicast() && strings.Count(peerIP.String(), ":") >= 2) ||
					wireguard.IPCoveredByCIDRs(peerIP, currentCidrs) {
					continue
				}
				if peerIP.IsPrivate() {
					go func(peerIP, peerPubKey string, listenPort int) {
						networking.FindBestEndpoint(
							peerIP,
							peerPubKey,
							listenPort,
							metricPort,
						)
					}(peerIP.String(), peerPubKey, peerInfo.ListenPort)

				}
			}
		}
	}
}

func deleteHostCfg(client mqtt.Client, server string) {
	config.DeleteServerHostPeerCfg()
	nodes := config.GetNodes()
	for k, node := range nodes {
		node := node
		if node.Server == server {
			unsubscribeNode(client, &node)
			config.DeleteNode(k)
		}
	}
	DisposeServerEnrollment(server)
}

func parseNetworkFromTopic(topic string) string {
	return strings.Split(topic, "/")[2]
}

func parseServerFromTopic(topic string) string {
	return strings.Split(topic, "/")[3]
}

func getAllAllowedIPs(peers []wgtypes.PeerConfig) (cidrs []net.IPNet) {
	if len(peers) > 0 { // nil check
		for i := range peers {
			peer := peers[i]
			cidrs = append(cidrs, peer.AllowedIPs...)
		}
	}
	if cidrs == nil {
		cidrs = []net.IPNet{}
	}
	return
}

func handleFwUpdate(server string, payload *models.FwUpdate) {
	// Rebind WFP after iface up (Init often runs too early for default deny).
	firewall.RefreshACLInterface()

	// Desktop: only default-deny inbound on the mesh iface. ACL allows, egress,
	// and ingress are enforced server-side — ignore FwUpdate payload locally.
	if IsDesktopBuild() {
		firewall.ApplyDesktopACLDefaults()
		return
	}

	if payload.IsEgressGw {
		firewall.SetEgressRoutes(server, payload.EgressInfo)
	} else {
		firewall.DeleteEgressGwRoutes(server)
	}
	if payload.IsIngressGw {
		firewall.ProcessIngressUpdate(server, payload.IngressInfo)
	} else {
		firewall.RemoveIngressRoutingRules(server)
	}
	firewall.ProcessAclRules(server, payload)
}

func getServerBrokerStatus() (bool, error) {
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return false, errors.New("server is nil")
	}

	url := fmt.Sprintf("https://%s/api/server/status", server.API)
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	headers.Set(scope.HeaderTenantID, config.Netclient().TenantID)
	respBytes, err := ncutils.SendRequest(http.MethodGet, url, headers, nil)
	if err != nil {
		logger.Log(1, "failed to read from server during metrics publish", err.Error())
		return false, err
	}

	response := make(map[string]interface{})
	err = json.Unmarshal(respBytes.Bytes(), &response)
	if err != nil {
		return false, err
	}

	if _, ok := response["is_broker_conn_open"]; ok {
		return response["is_broker_conn_open"].(bool), nil
	}

	return response["broker_connected"].(bool), nil
}

// MQTT Fallback Mechanism
func mqFallback(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	mqFallbackTicker := time.NewTicker(time.Second * 30)
	for {
		select {
		case <-ctx.Done():
			mqFallbackTicker.Stop()
			slog.Info("mqfallback routine stop")
			return
		case <-mqFallbackTicker.C: // Execute pull every 30 seconds
			skip := true
			if connected, err := getServerBrokerStatus(); err == nil && !connected {
				skip = false
			}
			if skip && ((Mqclient != nil && Mqclient.IsConnectionOpen() && Mqclient.IsConnected()) || config.CurrServer == "") {
				continue
			}
			// Partial / demoted enrollment — nothing to pull until Desktop re-registers.
			if !IsServerFullyRegistered("") {
				continue
			}
			// Call netclient http config pull
			slog.Info("### mqfallback routine execute")
			//auth.CleanJwtToken()
			response, resetInterface, replacePeers, err := Pull(false, false, false)
			if err != nil {
				if auth.IsMissingHostError(err) {
					slog.Warn("pull failed; host missing on server", "error", err)
				} else {
					slog.Error("pull failed", "error", err)
				}
			} else {
				mqFallbackPull(response, resetInterface, replacePeers)
				server := config.GetServer(config.CurrServer)
				if server == nil {
					continue
				}
				slog.Info("re-attempt mqtt connection after pull")
				if Mqclient != nil {
					Mqclient.Disconnect(0)
				}
				if err := setupMQTT(server); err != nil {
					slog.Error("unable to connect to broker", "server", server.Broker, "error", err)
				}
			}

		}
	}
}

// MQFallbackPull applies a host pull when MQTT is down. Desktop sync uses this.
func MQFallbackPull(pullResponse models.HostPull, resetInterface, replacePeers bool) {
	mqFallbackPull(pullResponse, resetInterface, replacePeers)
}

// MQTT Fallback Config Pull
func mqFallbackPull(pullResponse models.HostPull, resetInterface, replacePeers bool, release ...func()) {
	serverName := config.CurrServer
	server := config.GetServer(serverName)
	var saveServerConfig bool
	if server == nil {
		slog.Error("server not found in config", "server", serverName)
		return
	}
	if pullResponse.ServerConfig.Version != config.Version {
		slog.Warn("server/client version mismatch", "server", pullResponse.ServerConfig.Version, "client", config.Version)
		vlt, err := versionLessThan(config.Version, pullResponse.ServerConfig.Version)
		if err != nil {
			slog.Error("error checking version less than", "error", err)
			return
		}
		if vlt && config.Netclient().Host.AutoUpdate {
			slog.Info("updating client to server's version", "version", pullResponse.ServerConfig.Version)
			upgMutex.Lock()
			skip, err := useVersion(pullResponse.ServerConfig.Version, false)
			if skip {
				slog.Warn("skipping auto-upgrade inside container, update the container image instead", "version", pullResponse.ServerConfig.Version)
			} else if err != nil {
				slog.Error("error updating client to server's version", "error", err)
			} else {
				slog.Info("updated client to server's version", "version", pullResponse.ServerConfig.Version)
				if len(release) > 0 {
					release[0]()
				}
				if err := hardRestart(); err == nil {
					upgMutex.Unlock()
					return
				}
			}
			upgMutex.Unlock()
		}
	}
	if pullResponse.ServerConfig.Version != server.Version {
		slog.Info("updating server version", "server", serverName, "version", pullResponse.ServerConfig.Version)
		server.Version = pullResponse.ServerConfig.Version
		config.WriteServerConfig()
	}
	if pullResponse.ServerConfig.MetricsPort != 0 && pullResponse.ServerConfig.MetricsPort != server.MetricsPort {
		logger.Log(0, fmt.Sprintf("restart trigger: mq fallback metrics port %d -> %d", server.MetricsPort, pullResponse.ServerConfig.MetricsPort))
		server.MetricsPort = pullResponse.ServerConfig.MetricsPort
		config.WriteServerConfig()
		daemon.Restart()
	}
	if pullResponse.ServerConfig.IPDetectionInterval != 0 && pullResponse.ServerConfig.IPDetectionInterval != server.IPDetectionInterval {
		ipTicker.Reset(time.Second * time.Duration(pullResponse.ServerConfig.IPDetectionInterval))
		server.IPDetectionInterval = pullResponse.ServerConfig.IPDetectionInterval
		saveServerConfig = true
	}
	if !pullResponse.ServerConfig.EndpointDetection {
		cache.EndpointCache.Clear()
		cache.SkipEndpointCache.Clear()
	}
	config.UpdateHostPeers(pullResponse.Peers)
	ifaceRepaired := wireguard.EnsureNodeAddrs()
	wireguard.ClearEndpointCachesForRemovedPeers(pullResponse.Peers)
	proxyuplink.UpdatePeerIDs(pullResponse.PeerIDs)
	config.SetEnablePQC(pullResponse.Host.EnablePQC)
	if pullResponse.Host.EnablePQC {
		initPQCManager(context.Background())
	}
	_ = wireguard.SetPeers(pullResponse.ReplacePeers)
	if pullResponse.ClearAutoRelayThrottle {
		clearAutoRelaySignalThrottle()
	}
	setAutoRelayNodes(pullResponse.AutoRelayNodes, pullResponse.GwNodes, pullResponse.Nodes)

	if IsDesktopBuild() {
		scheduleAutoRelayPeerScan()
	}
	if proxyuplink.ActiveServer() != nil {
		proxyuplink.RefreshTCPPeerRoutes()
	}
	tcpModeFlipped := maybeRestartForTCPUplink()
	if !tcpModeFlipped {
		reconcileTCPUplink(server, pullResponse.PeerIDs)
	}
	//setup the default gateway when change_default_gw set to true (after peers).
	// ReplacePeers forces a reinstall so OS exit routes are restored after ACL
	// (or other full-replace) updates even if the IGW monitor nexthop is unchanged.
	logIGWDecision("host-update", pullResponse.ChangeDefaultGw)
	exitRoutingChanged := false
	if !config.AnyNodeConnected() {
		if len(config.Netclient().CurrGwNmIP) > 0 || len(config.Netclient().CurrGwNmIP6) > 0 {
			logger.Log(0, "tearing down internet gateway (host-update, no node connected)")
			exitRoutingChanged = true
			if err := wireguard.RestoreInternetGw(); err != nil {
				slog.Error("error restoring default gateway", "error", err.Error())
			}
		}
		wireguard.RemoveEgressRoutes()
		wireguard.SetEgressRoutesInCache([]models.EgressNetworkRoutes{})
	} else if pullResponse.ChangeDefaultGw {
		gw4, gw6 := wireguard.NormalizeIGWNexthops(pullResponse.DefaultGwIp, pullResponse.DefaultGwIp6)
		// Forced refresh (replacePeers / iface repair) must reinstall even if the
		// monitor rejected this nexthop — that restarts grace with a clean slate.
		// RejectedIGW only blocks the plain same-nexthop path so periodic pulls
		// cannot undo a health clear.
		forceIGW := replacePeers || ifaceRepaired
		if !forceIGW && wireguard.GetIGWMonitor().RejectedIGW(gw4, gw6) {
			logger.Log(0, "skipping internet gateway install: monitor rejected this nexthop")
		} else if forceIGW || !wireguard.GetIGWMonitor().IsCurrentIGW(gw4, gw6) {
			igw, ok := wireguard.FindInternetGwPeer(pullResponse.Peers, gw4, gw6)
			if !ok {
				slog.Error("internet gateway peer not found in peer update; skipping default gateway setup")
			} else {
				if len(config.Netclient().CurrGwNmIP) > 0 || len(config.Netclient().CurrGwNmIP6) > 0 {
					exitRoutingChanged = true
					_ = wireguard.RestoreInternetGw()
				}
				if err := wireguard.SetInternetGw(igw.PublicKey.String(), gw4, gw6); err != nil {
					slog.Error("error setting default gateway", "error", err.Error())
					// Continue applying peers even if IGW setup failed.
				} else {
					exitRoutingChanged = true
					callRememberDesiredWantIGW()
				}
			}
		} else {
			// Already installed; avoid a Restore/Set flap. Refresh LAN pins so
			// site-egress and alternate internet-exit peer underlays stay off
			// the exit default route.
			wireguard.RefreshInternetGwHostPins()
		}
	} else if len(config.Netclient().CurrGwNmIP) > 0 || len(config.Netclient().CurrGwNmIP6) > 0 {
		// Same as peer-update: restore LAN unless desktop is mid-select/restore
		// and still wants an exit (defer + reconcile below).
		if callHoldIGWTeardown() {
			logger.Log(0, "deferring internet gateway teardown (host-update, desktop still wants exit)")
			callNotePendingExitReconcile()
		} else {
			logger.Log(0, "tearing down internet gateway (host-update, change_default_gw=false)")
			exitRoutingChanged = true
			if err := wireguard.RestoreInternetGw(); err != nil {
				slog.Error("error restoring default gateway", "error", err.Error())
			}
		}
	}
	if config.AnyNodeConnected() && !pullResponse.ChangeDefaultGw {
		// Host-update used to tear down without re-driving selection; peer-update
		// already reconciled here. Without this, a ChangeDefaultGw=false pull
		// could leave Desktop without exit until an unrelated peer update.
		callReconcileExitIfDesired()
	}
	if config.AnyNodeConnected() {
		if len(pullResponse.EgressRoutes) > 0 {
			if ifaceRepaired {
				wireguard.InvalidateEgressRouteCache()
			}
			wireguard.SetEgressRoutes(pullResponse.EgressRoutes)
			wireguard.SetEgressRoutesInCache(pullResponse.EgressRoutes)
		} else {
			wireguard.RemoveEgressRoutes()
			wireguard.SetEgressRoutesInCache([]models.EgressNetworkRoutes{})
		}
	}
	if pullResponse.ServerConfig.EndpointDetection {
		go handleEndpointDetection(pullResponse.Peers, pullResponse.HostNetworkInfo)
	}
	syncEgressDomains(pullResponse.EgressWithDomains)
	pullResponse.DnsNameservers = FilterDnsNameservers(pullResponse.DnsNameservers)
	dnsChange, dnsChanged := dns.DiffServer(server, pullResponse.ServerConfig.ManageDNS, pullResponse.ServerConfig.DefaultDomain, pullResponse.NameServers, pullResponse.DnsNameservers)
	if dnsChanged {
		saveServerConfig = true
	}

	reloadStun := false
	if pullResponse.ServerConfig.Stun != server.Stun {
		logger.Log(0, fmt.Sprintf("restart trigger: mq fallback stun %t -> %t", server.Stun, pullResponse.ServerConfig.Stun))
		server.Stun = pullResponse.ServerConfig.Stun
		saveServerConfig = true
		reloadStun = true
	}
	if pullResponse.ServerConfig.StunServers != server.StunServers {
		logger.Log(0, fmt.Sprintf("restart trigger: mq fallback stun servers %q -> %q", server.StunServers, pullResponse.ServerConfig.StunServers))
		server.StunServers = pullResponse.ServerConfig.StunServers
		saveServerConfig = true
		reloadStun = true
	}
	if pullResponse.ServerConfig.IsPro && !server.IsPro {
		server.IsPro = true
		saveServerConfig = true
	}

	if saveServerConfig {
		config.UpdateServer(serverName, *server)
		_ = config.WriteServerConfig()
	}
	dns.ApplyForUpdate(server, dnsChange, exitRoutingChanged)

	if pullResponse.Host.EnableFlowLogs {
		_ = flow.GetManager().Start(pullResponse.AddressIdentityMap)
	} else {
		_ = flow.GetManager().Stop()
	}

	// Desktop/RAC builds never run the embedded SSH server (all OS).
	if pullResponse.Host.ManageSSH && !IsDesktopBuild() {
		if err := sshserver.GetManager().Start(pullResponse.AddressIdentityMap, pullResponse.SshAuthorizedIdentities); err != nil {
			slog.Error("[sshserver] failed to start", "error", err)
		}
	} else {
		_ = sshserver.GetManager().Stop()
	}

	slog.Debug("[pqc] host pull",
		"enable_pqc", pullResponse.Host.EnablePQC,
		"local", config.Netclient() != nil && config.Netclient().EnablePQC,
		"peers", len(pullResponse.Peers))
	if pullResponse.Host.EnablePQC {
		initPQCManager(context.Background())
		notifyPQCPeersUpdated()
	} else if m := pqc.GetManager(); m != nil {
		slog.Debug("[pqc] disabling after host pull")
		m.DisableAndClear(pqc.ReasonDisablePQC)
	}

	if reloadStun {
		_ = daemon.Restart()
	}

	handleFwUpdate(serverName, &pullResponse.FwUpdate)

	go networking.RefreshPeerInfoCache()

	// Pull may report that the WireGuard iface needs a rebuild (address/peer
	// drift). Host-update MQTT paths apply this after mqFallbackPull via the
	// outer resetInterface flag; the mq-fallback ticker and MQFallbackPull
	// callers must honor it here or the iface stays stale until a daemon restart.
	if resetInterface {
		resetInterfaceFunc()
	}
}

func CheckEgressDomainUpdates() {
	slog.Debug("checking egress domain updates")

	egressDomains := wireguard.GetEgressDomains()
	if len(egressDomains) == 0 {
		slog.Debug("no egress domains to process")
		return
	}

	slog.Info("processing egress domains", "count", len(egressDomains))
	for _, domainI := range egressDomains {
		if !isLocalEgressGateway(domainI) {
			slog.Debug("skipping egress domain resolution on non-gateway host",
				"domain", domainI.Domain, "gateway_host", domainI.Host.ID.String())
			continue
		}
		slog.Debug("checking egress domain", "domain", domainI.Domain)
		processEgressDomain(domainI, false)
	}
}

func processEgressDomain(domainI models.EgressDomain, forceUpdate bool) {
	slog.Info("processing egress domain", "domain", domainI.Domain)

	if !isLocalEgressGateway(domainI) {
		slog.Debug("skipping egress domain update on non-gateway host", "domain", domainI.Domain)
		return
	}

	// Resolve domain to IP addresses
	ips, err := resolveDomainToIPs(domainI.Domain)
	if err != nil {
		slog.Error("failed to resolve egress domain", "domain", domainI.Domain, "error", err)
		return
	}
	if len(ips) == 0 {
		slog.Warn("no IP addresses resolved for domain", "domain", domainI.Domain)
		return
	}
	// Get current cached IPs for this domain
	currentIps := wireguard.GetDomainAnsFromCache(domainI)
	slog.Debug("domain resolution check", "domain", domainI.Domain, "domain_id", domainI.ID, "cached_ips", currentIps, "resolved_ips", ips)

	// Check if there are any changes
	hasChanges := false
	shouldUpdateCache := false

	if len(currentIps) == 0 {
		// First time processing this domain or cache miss
		hasChanges = true
		shouldUpdateCache = true
		slog.Info("first time processing domain or cache miss", "domain", domainI.Domain, "ips", ips)
	} else {
		// Compare current and new IPs
		slices.Sort(currentIps)
		slices.Sort(ips)
		if !slices.Equal(currentIps, ips) {
			hasChanges = true
			slog.Info("domain IPs changed", "domain", domainI.Domain, "old_ips", currentIps, "new_ips", ips)

			// Check if old IPs are still reachable before updating cache
			oldIPsReachable := checkIPConnectivity(currentIps)
			if !oldIPsReachable {
				shouldUpdateCache = true
				slog.Debug("old IPs are not reachable, updating cache with new IPs", "domain", domainI.Domain, "old_ips", currentIps, "new_ips", ips)
			} else {
				slog.Debug("old IPs are still reachable, keeping current cache to maintain stability", "domain", domainI.Domain, "old_ips", currentIps)
			}
		} else {
			slog.Debug("no changes detected for domain", "domain", domainI.Domain, "ips", ips)
		}
	}
	if !forceUpdate {
		// Only proceed if there are changes and we should update the cache
		if !hasChanges || !shouldUpdateCache {
			if !hasChanges {
				slog.Debug("skipping server update - no changes detected", "domain", domainI.Domain)
			} else {
				slog.Debug("skipping server update - old IPs are still reachable", "domain", domainI.Domain)
			}
			return
		}
	}
	// Clear existing ranges and add new ones
	domainI.Node.EgressGatewayRanges = []string{}
	for _, ip := range ips {
		// Add as /32 for IPv4 or /128 for IPv6
		if net.ParseIP(ip).To4() != nil {
			domainI.Node.EgressGatewayRanges = append(domainI.Node.EgressGatewayRanges, ip+"/32")
		} else {
			domainI.Node.EgressGatewayRanges = append(domainI.Node.EgressGatewayRanges, ip+"/128")
		}
	}

	slog.Info("sending egress domain update to server", "domain", domainI.Domain, "ips", ips, "ranges", domainI.Node.EgressGatewayRanges)

	// Send the updated host info back to server
	err = hostServerUpdate(models.HostUpdate{
		Action:       models.EgressUpdate,
		Host:         domainI.Host,
		Node:         domainI.Node,
		EgressDomain: domainI,
	})
	if err != nil {
		slog.Error("failed to send egress domain update to server", "domain", domainI.Domain, "error", err)
		return
	}

	// Update the cache only after successfully sending the update to the server
	// This ensures that if the function is called again before the server update completes,
	// it will still see the old cached IPs and attempt the update again
	wireguard.SetDomainAnsInCache(domainI, ips)
	slog.Info("successfully updated egress domain cache after server update", "domain", domainI.Domain, "ips", ips)
}

// checkIPConnectivity checks if at least one of the given IP addresses is reachable
func checkIPConnectivity(ips []string) bool {
	if len(ips) == 0 {
		return false
	}

	// Check connectivity for each IP - at least ONE must be reachable
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			slog.Debug("invalid IP address", "ip", ipStr)
			continue
		}

		ipReachable := false

		// Use a simple TCP connection test to check reachability
		// Try common ports that might be open (80, 443, 22)
		ports := []int{80, 443, 22}
		for _, port := range ports {
			address := net.JoinHostPort(ipStr, fmt.Sprintf("%d", port))
			network := "tcp4"
			if ip.To4() == nil {
				network = "tcp6"
			}
			conn, err := net.DialTimeout(network, address, 3*time.Second)
			if err == nil {
				conn.Close()
				slog.Debug("IP is reachable", "ip", ipStr, "port", port)
				ipReachable = true
				break
			}
		}

		// If TCP connection fails, try ICMP ping for external IPs
		if !ipReachable {
			// Use the existing ping functionality from metrics package
			connected, _ := metrics.ExtPeerConnStatus(ipStr, 3)
			if connected {
				slog.Debug("IP is reachable via ping", "ip", ipStr)
				ipReachable = true
			}
		}

		// If at least one IP is reachable, pass the check
		if ipReachable {
			slog.Debug("at least one IP is reachable", "ip", ipStr)
			return true
		}

		slog.Debug("IP is not reachable", "ip", ipStr)
	}

	slog.Debug("no IPs are reachable", "ips", ips)
	return false
}

// resolveDomainToIPs resolves a domain name to IP addresses via public DNS.
func resolveDomainToIPs(domain string) ([]string, error) {
	lookupDomain, err := dns.NormalizeEgressLookupDomain(domain)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.TrimSpace(domain), "*.") {
		slog.Debug("normalized wildcard egress domain for lookup", "domain", domain, "lookup_domain", lookupDomain)
	}

	lookUpIPs, err := dns.LookupHostViaPublicDNS(lookupDomain)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve domain %s (lookup %s via public DNS): %w", domain, lookupDomain, err)
	}
	if len(lookUpIPs) == 0 {
		return nil, fmt.Errorf("no IP addresses found for domain %s (lookup %s)", domain, lookupDomain)
	}

	result := make([]string, 0, len(lookUpIPs))
	for _, ip := range lookUpIPs {
		if ip != nil {
			result = append(result, ip.String())
		}
	}
	return result, nil
}
