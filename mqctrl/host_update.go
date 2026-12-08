package mqctrl

import (
	"encoding/json"
	"strings"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

func (c *Controller) handleHostUpdate(client mqtt.Client, msg mqtt.Message) {
	if len(msg.Payload()) == 0 {
		return
	}
	serverName := topicTail(msg.Topic())
	if serverName == "" {
		serverName = c.server
	}
	server := config.GetServer(serverName)
	if server == nil {
		slog.Error("mqctrl: host update server not found", "server", serverName)
		return
	}
	data, err := nmclient.DecryptServerMsg(server.Name, msg.Payload())
	if err != nil {
		slog.Error("mqctrl: decrypt host update", "error", err)
		c.emitError(err.Error())
		return
	}
	var hostUpdate models.HostUpdate
	if err := json.Unmarshal(data, &hostUpdate); err != nil {
		slog.Error("mqctrl: unmarshal host update", "error", err)
		c.emitError(err.Error())
		return
	}
	slog.Info("mqctrl: host update", "server", serverName, "action", hostUpdate.Action)

	switch hostUpdate.Action {
	case models.Upgrade, models.ForceUpgrade:
		c.clearRetained(client, msg.Topic())
		slog.Info("mqctrl: ignoring client upgrade on mobile/portable runtime")
	case models.JoinHostToNetwork:
		c.handleJoinHostToNetwork(client, msg.Topic(), serverName, hostUpdate)
	case models.DeleteHost:
		c.clearRetained(client, msg.Topic())
		c.handleDeleteHost(hostUpdate)
	case models.HostMqAction("FORCE_LOGOUT"):
		c.clearRetained(client, msg.Topic())
		c.emitSessionEnded("force_logout")
	case models.UpdateHost:
		c.handleUpdateHost(client, msg.Topic(), hostUpdate)
	case models.RequestAck:
		c.clearRetained(client, msg.Topic())
		if err := nmclient.PublishHostUpdate(models.HostUpdate{Action: models.Acknowledgement}); err != nil {
			slog.Error("mqctrl: ACK publish failed", "error", err)
		}
	case models.RequestPull, models.SignalPull:
		c.clearRetained(client, msg.Topic())
		c.handlePullRequest()
	case models.CollectMetrics:
		c.mu.Lock()
		fn := c.onCollectMetrics
		c.mu.Unlock()
		if fn != nil {
			go fn()
		}
	case models.UpdateKeys:
		c.clearRetained(client, msg.Topic())
		slog.Warn("mqctrl: UPDATE_KEYS ignored on portable runtime (no OS WireGuard key rotate)")
	case models.SignalHost:
		c.clearRetained(client, msg.Topic())
		slog.Debug("mqctrl: SignalHost ignored (peer-watch not in mqctrl)")
	case models.EgressUpdate, models.CheckAutoAssignGw:
		slog.Debug("mqctrl: ignoring host action", "action", hostUpdate.Action)
	default:
		slog.Warn("mqctrl: unknown host action", "action", hostUpdate.Action)
	}
}

func (c *Controller) handleJoinHostToNetwork(client mqtt.Client, topic, serverName string, hostUpdate models.HostUpdate) {
	nodeCfg := config.Node{CommonNode: hostUpdate.Node.CommonNode}
	config.UpdateNodeMap(hostUpdate.Node.Network, nodeCfg)
	server := config.GetServer(serverName)
	if server == nil {
		return
	}
	if server.Nodes == nil {
		server.Nodes = map[string]bool{}
	}
	server.Nodes[hostUpdate.Node.Network] = true
	config.UpdateServer(serverName, *server)
	_ = config.WriteNodeConfig()
	_ = config.WriteServerConfig()

	pull, result, err := nmclient.Pull(false, false, c.hooks)
	if err != nil {
		slog.Error("mqctrl: pull after join failed", "error", err)
		c.emitError(err.Error())
	} else {
		c.emitPull(pull, result)
	}
	c.clearRetained(client, topic)
	if err := nmclient.PublishHostUpdate(models.HostUpdate{Action: models.Acknowledgement}); err != nil {
		slog.Error("mqctrl: join ACK failed", "error", err)
	}
	c.subscribeNodeTopics(client, &nodeCfg, serverName)
	c.emitConfigChanged()
	slog.Info("mqctrl: joined network via MQTT", "network", hostUpdate.Node.Network)
}

func (c *Controller) handleDeleteHost(hostUpdate models.HostUpdate) {
	nc := config.Netclient()
	if nc == nil {
		return
	}
	// Ignore deletes for a different host id (stale).
	if hostUpdate.Host.ID.String() != "" && hostUpdate.Host.ID != nc.ID {
		slog.Info("mqctrl: ignoring DELETE_HOST for other host",
			"current", nc.ID.String(), "deleted", hostUpdate.Host.ID.String())
		return
	}
	msgTenant := strings.TrimSpace(hostUpdate.Host.TenantID)
	curTenant := strings.TrimSpace(nc.TenantID)
	if curTenant != "" && msgTenant != "" && curTenant != msgTenant {
		slog.Info("mqctrl: ignoring DELETE_HOST for other tenant",
			"current", curTenant, "deleted", msgTenant)
		return
	}
	c.emitSessionEnded("delete_host")
}

func (c *Controller) handleUpdateHost(client mqtt.Client, topic string, hostUpdate models.HostUpdate) {
	_, _, sendHostUpdate := config.UpdateHost(&hostUpdate.Host)
	_ = config.WriteNetclientConfig()
	if sendHostUpdate {
		if err := nmclient.PublishHostUpdate(models.HostUpdate{Action: models.UpdateHost}); err != nil {
			slog.Error("mqctrl: publish host after update", "error", err)
		}
	}
	c.clearRetained(client, topic)
	c.emitConfigChanged()
}

func (c *Controller) handlePullRequest() {
	pull, result, err := nmclient.Pull(false, false, c.hooks)
	if err != nil {
		slog.Error("mqctrl: pull request failed", "error", err)
		c.emitError(err.Error())
		return
	}
	c.emitPull(pull, result)
	c.emitConfigChanged()
	c.RefreshSubscriptions()
}
