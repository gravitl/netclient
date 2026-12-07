package mobile

import (
	"fmt"
	"os"
	"sync"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/mqctrl"
	"github.com/gravitl/netclient/nmclient"
)

// Client is the mobile SDK entrypoint.
type Client struct {
	mu          sync.Mutex
	initialized bool
	configDir   string
	listener    TunnelListener
	stopRefresh chan struct{}
	stopHealth  chan struct{}
	sess        *sessionState
	mq          *mqctrl.Controller
	failover    *device.ExitFailover
}

// NewClient creates an uninitialized mobile client.
func NewClient() *Client {
	return &Client{sess: &sessionState{}}
}

// Initialize sets the sandbox config directory and loads existing state if present.
func (c *Client) Initialize(configDir string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if configDir == "" {
		return fmt.Errorf("configDir is required")
	}
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	config.SetRootPath(configDir)
	c.configDir = configDir

	// Best-effort load; missing files are fine on first run.
	_, _ = config.ReadNetclientConfig()
	_ = config.ReadNodeConfig()
	_ = config.ReadServerConf()

	// Mirror desktop cmd.checkConfig: seed host ID, keys, name, etc.
	if err := nmclient.EnsureLocalHostDefaults(); err != nil {
		return fmt.Errorf("initialize host defaults: %w", err)
	}

	c.initialized = true
	c.notifyStatusLocked()
	return nil
}

// SetListener registers callbacks for tunnel config and status updates.
func (c *Client) SetListener(l TunnelListener) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listener = l
}

// Close stops background refresh/MQTT/health and releases the listener.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopRefresh != nil {
		close(c.stopRefresh)
		c.stopRefresh = nil
	}
	c.stopLiveLocked()
	c.listener = nil
	c.initialized = false
	return nil
}

func (c *Client) requireInit() error {
	if c == nil || !c.initialized {
		return fmt.Errorf("client not initialized")
	}
	return nil
}

func (c *Client) notifyStatusLocked() {
	if c.listener == nil {
		return
	}
	c.listener.OnStatusChanged(c.statusLocked())
}

func (c *Client) notifyTunnelLocked() {
	if c.listener == nil {
		return
	}
	c.listener.OnTunnelConfigUpdated(c.tunnelConfigLocked())
}

func (c *Client) notifyError(code int, message string) {
	c.mu.Lock()
	l := c.listener
	c.mu.Unlock()
	if l != nil {
		l.OnError(code, message)
	}
}

func (c *Client) statusLocked() *Status {
	s := &Status{
		Initialized: c.initialized,
		Server:      config.CurrServer,
		Message:     "",
	}
	if c.sess != nil && c.sess.authToken() != "" {
		s.HasSession = true
	}
	if config.CurrServer != "" {
		if srv := config.GetServer(config.CurrServer); srv != nil && srv.Server != "" {
			s.Enrolled = true
		}
	}
	connected := 0
	for _, n := range config.GetNodes() {
		if n.Connected {
			connected++
		}
	}
	s.ConnectedNetworks = connected
	if nc := config.Netclient(); nc != nil {
		s.PeerCount = len(nc.HostPeers)
	}
	return s
}
