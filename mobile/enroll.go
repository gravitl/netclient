package mobile

import (
	"errors"
	"fmt"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/nmclient"
)

// Enroll registers this device with a Netmaker enrollment token.
func (c *Client) Enroll(enrollmentToken string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		c.emitErrorLocked(ErrCodeNotInitialized, err.Error())
		return err
	}
	if err := nmclient.Enroll(enrollmentToken); err != nil {
		code := ErrCodeNetwork
		if errors.Is(err, auth.ErrMDMDenied) {
			code = ErrCodeNetwork
		}
		c.emitErrorLocked(code, err.Error())
		return err
	}
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	return nil
}

// JoinNetwork ensures the named network exists locally after a refresh.
// Enrollment tokens typically already place the host on networks; this call
// refreshes config and verifies the network is present.
func (c *Client) JoinNetwork(network string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		c.emitErrorLocked(ErrCodeNotInitialized, err.Error())
		return err
	}
	if network == "" {
		err := fmt.Errorf("network is required")
		c.emitErrorLocked(ErrCodeConfig, err.Error())
		return err
	}
	if _, ok := config.GetNodes()[network]; ok {
		return nil
	}
	if err := c.refreshLocked(); err != nil {
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
		return err
	}
	if _, ok := config.GetNodes()[network]; !ok {
		err := fmt.Errorf("network %s not found after refresh", network)
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
		return err
	}
	c.notifyStatusLocked()
	return nil
}

// LeaveNetwork removes the device from a network on the server and locally.
func (c *Client) LeaveNetwork(network string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		c.emitErrorLocked(ErrCodeNotInitialized, err.Error())
		return err
	}
	if err := nmclient.LeaveNetwork(network); err != nil {
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
		return err
	}
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	return nil
}

func (c *Client) emitErrorLocked(code int, message string) {
	if c.listener != nil {
		c.listener.OnError(code, message)
	}
}
