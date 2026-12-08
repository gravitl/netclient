package mqctrl

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/logic"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

const connectTimeout = 30 * time.Second

// Handler receives config-plane MQTT events after local state is applied.
// Callers must not expect OS WireGuard/DNS side effects here.
type Handler interface {
	OnPeerUpdate(result nmclient.PeerUpdateResult)
	OnPullApplied(pull models.HostPull, result nmclient.ApplyPullResult)
	OnSessionEnded(reason string)
	OnError(message string)
}

// Controller is a portable MQTT control-plane client. It applies peer/host/node
// updates via nmclient/config and never touches WireGuard devices.
type Controller struct {
	mu              sync.Mutex
	client          mqtt.Client
	handler         Handler
	hooks           nmclient.ApplyPullHooks
	onCollectMetrics func()
	running         bool
	server          string
}

// Options configures the MQTT controller.
type Options struct {
	Handler Handler
	Hooks   nmclient.ApplyPullHooks
	// OnCollectMetrics is invoked for COLLECT_METRICS host actions (optional).
	OnCollectMetrics func()
}

// Start connects to the current server broker and subscribes to host + node topics.
func (c *Controller) Start(opts Options) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return nil
	}
	serverName := config.CurrServer
	server := config.GetServer(serverName)
	if server == nil || strings.TrimSpace(server.Broker) == "" {
		return errors.New("server broker not configured")
	}
	c.handler = opts.Handler
	c.hooks = opts.Hooks
	c.onCollectMetrics = opts.OnCollectMetrics
	c.server = serverName

	mqOpts := mqtt.NewClientOptions()
	mqOpts.AddBroker(server.Broker)
	if server.BrokerType == "emqx" {
		mqOpts.SetUsername(config.Netclient().ID.String())
		mqOpts.SetPassword(config.Netclient().HostPass)
	} else {
		mqOpts.SetUsername(server.MQUserName)
		mqOpts.SetPassword(server.MQPassword)
	}
	mqOpts.SetClientID(logic.RandomString(23))
	mqOpts.SetAutoReconnect(true)
	mqOpts.SetConnectRetry(true)
	mqOpts.SetConnectRetryInterval(time.Second << 2)
	mqOpts.SetKeepAlive(time.Second * 15)
	mqOpts.SetWriteTimeout(time.Minute)
	mqOpts.SetCleanSession(true)
	mqOpts.SetOrderMatters(false)
	mqOpts.SetResumeSubs(true)
	mqOpts.SetOnConnectHandler(func(client mqtt.Client) {
		c.subscribeAll(client, serverName)
	})
	mqOpts.SetConnectionLostHandler(func(_ mqtt.Client, err error) {
		slog.Warn("mqctrl: broker connection lost", "server", server.Broker, "error", err)
	})

	client := mqtt.NewClient(mqOpts)
	var connectErr error
	for i := 0; i < 3; i++ {
		token := client.Connect()
		if !token.WaitTimeout(connectTimeout) {
			connectErr = errors.New("connect timeout")
			continue
		}
		if token.Error() != nil {
			connectErr = token.Error()
			continue
		}
		connectErr = nil
		break
	}
	if connectErr != nil {
		return fmt.Errorf("mqctrl connect: %w", connectErr)
	}
	c.client = client
	c.running = true
	slog.Info("mqctrl: connected", "server", serverName, "broker", server.Broker)
	return nil
}

// Stop disconnects from the broker.
func (c *Controller) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running {
		return
	}
	if c.client != nil && c.client.IsConnected() {
		c.client.Disconnect(250)
	}
	c.client = nil
	c.running = false
}

// Running reports whether the controller is connected/started.
func (c *Controller) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// RefreshSubscriptions re-subscribes host + per-node topics (e.g. after join).
func (c *Controller) RefreshSubscriptions() {
	c.mu.Lock()
	client := c.client
	server := c.server
	running := c.running
	c.mu.Unlock()
	if !running || client == nil || !client.IsConnected() {
		return
	}
	c.subscribeAll(client, server)
}

func (c *Controller) subscribeAll(client mqtt.Client, serverName string) {
	c.subscribeHostTopics(client, serverName)
	for _, node := range config.GetNodes() {
		n := node
		c.subscribeNodeTopics(client, &n, serverName)
	}
}

func (c *Controller) subscribeHostTopics(client mqtt.Client, serverName string) {
	host := config.Netclient()
	if host == nil {
		return
	}
	serverName = config.NormalizeServerHost(serverName)
	hostID := host.ID.String()

	peerTopic := fmt.Sprintf("peers/host/%s/%s", hostID, serverName)
	c.subscribe(client, peerTopic, c.handlePeerUpdate)

	hostTopic := fmt.Sprintf("host/update/%s/%s", hostID, serverName)
	c.subscribe(client, hostTopic, c.handleHostUpdate)
}

func (c *Controller) subscribeNodeTopics(client mqtt.Client, node *config.Node, serverName string) {
	if node == nil || node.ID.String() == "" || node.Network == "" {
		return
	}
	serverName = config.NormalizeServerHost(serverName)
	nodeTopic := fmt.Sprintf("node/update/%s/%s", node.Network, node.ID.String())
	c.subscribe(client, nodeTopic, c.handleNodeUpdate)

	dnsTopic := fmt.Sprintf("host/dns/sync/%s/%s", node.Network, serverName)
	c.subscribe(client, dnsTopic, c.handleDNSSync)
}

func (c *Controller) unsubscribeNodeTopics(client mqtt.Client, network, nodeID string) {
	if client == nil {
		return
	}
	_ = client.Unsubscribe(
		fmt.Sprintf("node/update/%s/%s", network, nodeID),
		fmt.Sprintf("host/dns/sync/%s/%s", network, config.NormalizeServerHost(c.server)),
	)
}

func (c *Controller) subscribe(client mqtt.Client, topic string, handler mqtt.MessageHandler) {
	token := client.Subscribe(topic, 0, handler)
	if token.Wait() && token.Error() != nil {
		slog.Error("mqctrl: subscribe failed", "topic", topic, "error", token.Error())
		c.emitError(token.Error().Error())
		return
	}
	slog.Info("mqctrl: subscribed", "topic", topic)
}

func (c *Controller) clearRetained(client mqtt.Client, topic string) {
	if client == nil {
		return
	}
	token := client.Publish(topic, 0, true, []byte{})
	token.Wait()
}

func (c *Controller) handlePeerUpdate(_ mqtt.Client, msg mqtt.Message) {
	if len(msg.Payload()) == 0 {
		return
	}
	if len(config.GetNodes()) == 0 {
		return
	}
	serverName := topicTail(msg.Topic())
	if serverName == "" {
		serverName = c.server
	}
	data, err := nmclient.DecryptServerMsg(serverName, msg.Payload())
	if err != nil {
		slog.Error("mqctrl: decrypt peer update", "error", err)
		c.emitError(err.Error())
		return
	}
	peerUpdate, err := nmclient.DecodeHostPeerUpdate(data)
	if err != nil {
		slog.Error("mqctrl: unmarshal peer update", "error", err)
		c.emitError(err.Error())
		return
	}
	result, err := nmclient.ApplyPeerUpdateConfig(peerUpdate, c.hooks)
	if err != nil {
		slog.Error("mqctrl: apply peer update", "error", err)
		c.emitError(err.Error())
		return
	}
	c.emitPeer(result)
}

func (c *Controller) emitPeer(result nmclient.PeerUpdateResult) {
	c.mu.Lock()
	h := c.handler
	c.mu.Unlock()
	if h != nil {
		h.OnPeerUpdate(result)
	}
}

func (c *Controller) emitPull(pull models.HostPull, result nmclient.ApplyPullResult) {
	c.mu.Lock()
	h := c.handler
	c.mu.Unlock()
	if h != nil {
		h.OnPullApplied(pull, result)
	}
}

func (c *Controller) emitSessionEnded(reason string) {
	c.mu.Lock()
	h := c.handler
	c.mu.Unlock()
	if h != nil {
		h.OnSessionEnded(reason)
	}
}

func (c *Controller) emitError(message string) {
	c.mu.Lock()
	h := c.handler
	c.mu.Unlock()
	if h != nil {
		h.OnError(message)
	}
}

func (c *Controller) emitConfigChanged() {
	// Reuse peer-update path so native layers refresh TunnelConfig/status.
	c.emitPeer(nmclient.PeerUpdateResult{})
}

// topicTail returns the last path segment (server name for host/peer topics).
func topicTail(topic string) string {
	parts := strings.Split(topic, "/")
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

func topicPart(topic string, index int) string {
	parts := strings.Split(topic, "/")
	if index < 0 || index >= len(parts) {
		return ""
	}
	return parts[index]
}
