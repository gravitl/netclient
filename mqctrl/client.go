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
	"golang.org/x/exp/slog"
)

const connectTimeout = 30 * time.Second

// Handler receives config-only peer updates after local state is applied.
type Handler interface {
	OnPeerUpdate(result nmclient.PeerUpdateResult)
	OnError(message string)
}

// Controller is a portable MQTT control-plane client. It applies peer updates
// via nmclient and never touches WireGuard devices.
type Controller struct {
	mu       sync.Mutex
	client   mqtt.Client
	handler  Handler
	hooks    nmclient.ApplyPullHooks
	running  bool
	server   string
}

// Options configures the MQTT controller.
type Options struct {
	Handler Handler
	Hooks   nmclient.ApplyPullHooks
}

// Start connects to the current server broker and subscribes to host peer updates.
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
		c.subscribeHostPeers(client, serverName)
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

func (c *Controller) subscribeHostPeers(client mqtt.Client, serverName string) {
	host := config.Netclient()
	if host == nil {
		return
	}
	serverName = config.NormalizeServerHost(serverName)
	topic := fmt.Sprintf("peers/host/%s/%s", host.ID.String(), serverName)
	token := client.Subscribe(topic, 0, c.handlePeerUpdate)
	if token.Wait() && token.Error() != nil {
		slog.Error("mqctrl: subscribe failed", "topic", topic, "error", token.Error())
		c.emitError(token.Error().Error())
		return
	}
	slog.Info("mqctrl: subscribed", "topic", topic)
}

func (c *Controller) handlePeerUpdate(_ mqtt.Client, msg mqtt.Message) {
	if len(msg.Payload()) == 0 {
		return
	}
	if len(config.GetNodes()) == 0 {
		return
	}
	serverName := parseServerFromTopic(msg.Topic())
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
	c.emitUpdate(result)
}

func (c *Controller) emitUpdate(result nmclient.PeerUpdateResult) {
	c.mu.Lock()
	h := c.handler
	c.mu.Unlock()
	if h != nil {
		h.OnPeerUpdate(result)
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

func parseServerFromTopic(topic string) string {
	// peers/host/<hostID>/<server>
	parts := strings.Split(topic, "/")
	if len(parts) < 4 {
		return ""
	}
	return parts[len(parts)-1]
}
