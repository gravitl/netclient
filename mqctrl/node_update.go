package mqctrl

import (
	"encoding/json"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"golang.org/x/exp/slog"
)

func (c *Controller) handleNodeUpdate(client mqtt.Client, msg mqtt.Message) {
	if len(msg.Payload()) == 0 {
		return
	}
	network := topicPart(msg.Topic(), 2) // node/update/<network>/<nodeID>
	if network == "" {
		return
	}
	node := config.GetNode(network)
	server := config.GetServer(node.Server)
	if server == nil {
		server = config.GetServer(c.server)
	}
	if server == nil {
		slog.Error("mqctrl: node update server missing", "network", network)
		return
	}
	data, err := nmclient.DecryptServerMsg(server.Name, msg.Payload())
	if err != nil {
		slog.Error("mqctrl: decrypt node update", "error", err)
		c.emitError(err.Error())
		return
	}
	var serverNode models.Node
	if err := json.Unmarshal(data, &serverNode); err != nil {
		slog.Error("mqctrl: unmarshal node update", "error", err)
		c.emitError(err.Error())
		return
	}
	newNode := config.Node{CommonNode: serverNode.CommonNode}
	slog.Info("mqctrl: node update", "node", newNode.ID, "network", newNode.Network, "action", newNode.Action)

	switch newNode.Action {
	case schema.NODE_DELETE:
		c.unsubscribeNodeTopics(client, newNode.Network, newNode.ID.String())
		config.DeleteNode(newNode.Network)
		if srv := config.GetServer(c.server); srv != nil && srv.Nodes != nil {
			delete(srv.Nodes, newNode.Network)
			config.UpdateServer(c.server, *srv)
			_ = config.WriteServerConfig()
		}
		_ = config.WriteNodeConfig()
		c.emitConfigChanged()
		slog.Info("mqctrl: node deleted locally", "network", newNode.Network)
		return
	case schema.NODE_FORCE_UPDATE, schema.NODE_NOOP, "":
		// Fall through — persist node and refresh tunnel config.
	default:
		slog.Debug("mqctrl: node action", "action", newNode.Action)
	}

	// Keep local Connected flag unless the server is deleting the node.
	existing := config.GetNode(network)
	if existing.ID.String() != "" {
		newNode.Connected = existing.Connected
	}
	newNode.Action = schema.NODE_NOOP
	config.UpdateNodeMap(network, newNode)
	_ = config.WriteNodeConfig()
	c.emitConfigChanged()
}
