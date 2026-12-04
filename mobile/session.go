package mobile

import (
	"fmt"
	"strings"
	"sync"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/nmclient"
)

var mobileDeviceOpts = device.Options{AppName: device.AppMobile}

// session holds the active user JWT for device APIs (mirrors desktop uiapi session).
type sessionState struct {
	mu       sync.RWMutex
	server   string
	token    string
	username string
	tenantID string
}

func (c *Client) session() *sessionState {
	if c.sess == nil {
		c.sess = &sessionState{}
	}
	return c.sess
}

func (s *sessionState) set(server, token, username, tenantID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.server = strings.TrimSpace(server)
	s.token = strings.TrimSpace(token)
	s.username = strings.TrimSpace(username)
	s.tenantID = strings.TrimSpace(tenantID)
}

func (s *sessionState) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.server, s.token, s.username, s.tenantID = "", "", "", ""
}

func (s *sessionState) snapshot() (server, token, username, tenantID string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.server, s.token, s.username, s.tenantID
}

func (s *sessionState) authToken() string {
	_, token, _, _ := s.snapshot()
	return token
}

// SetSession stores the user JWT and registers the device with the server
// (same device-register path as desktop login).
func (c *Client) SetSession(server, token, username, tenantID string) error {
	c.mu.Lock()
	if err := c.requireInit(); err != nil {
		c.mu.Unlock()
		c.notifyError(ErrCodeNotInitialized, err.Error())
		return err
	}
	c.mu.Unlock()

	server = config.NormalizeServerHost(server)
	token = strings.TrimSpace(token)
	if server == "" || token == "" {
		err := fmt.Errorf("server and token are required")
		c.notifyError(ErrCodeConfig, err.Error())
		return err
	}

	sess := c.session()
	sess.set(server, token, username, tenantID)

	// Wire auth so Pull/Publish use the user JWT for user-owned devices.
	auth.UserTokenProvider = sess.authToken
	auth.SetPendingUserToken(token)
	defer auth.SetPendingUserToken("")

	if tenantID != "" {
		if nc := config.Netclient(); nc != nil {
			updated := *nc
			updated.TenantID = tenantID
			config.UpdateNetclient(updated)
			_ = config.WriteNetclientConfig()
		}
	}

	if err := device.Register(server, token, device.RegisterOptions{
		Options: mobileDeviceOpts,
	}); err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return err
	}

	// Sync peers/nodes after register (Pull without daemon restart).
	if _, _, err := nmclient.Pull(false, false, nmclient.ApplyPullHooks{}); err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		// Session is set; pull failure is non-fatal for registration itself.
	}

	// Restore previously connected networks / exit intent, then start MQTT.
	_ = c.RestoreDesiredConnections()

	c.mu.Lock()
	c.startLiveLocked()
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	c.mu.Unlock()
	return nil
}

// ClearSession drops the user JWT (logout). Does not tear down OS VPN —
// native code should disconnect the tunnel.
func (c *Client) ClearSession() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		return err
	}
	c.stopLiveLocked()
	if c.sess != nil {
		c.sess.clear()
	}
	auth.UserTokenProvider = nil
	auth.CleanJwtToken()
	c.notifyStatusLocked()
	return nil
}

// SessionToken returns the active user JWT, or empty when logged out.
func (c *Client) SessionToken() string {
	if c.session() == nil {
		return ""
	}
	return c.session().authToken()
}

func (c *Client) requireSession() (server, token string, err error) {
	if err := c.requireInit(); err != nil {
		return "", "", err
	}
	server, token, _, _ = c.session().snapshot()
	if token == "" {
		return "", "", fmt.Errorf("user session required")
	}
	return server, token, nil
}
