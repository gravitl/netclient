package mobile

import (
	"fmt"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/nmclient"
)

// GetNetworks returns locally known Netmaker networks.
func (c *Client) GetNetworks() *NetworkList {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := &NetworkList{items: make([]*Network, 0)}
	if err := c.requireInit(); err != nil {
		return list
	}
	for name, node := range config.GetNodes() {
		n := &Network{
			Name:      name,
			Connected: node.Connected,
			Server:    node.Server,
			NodeID:    node.ID.String(),
		}
		if node.Address.IP != nil {
			n.Address = node.Address.IP.String()
		}
		if node.Address6.IP != nil {
			n.Address6 = node.Address6.IP.String()
		}
		list.items = append(list.items, n)
	}
	return list
}

// GetStatus returns the current SDK status snapshot.
func (c *Client) GetStatus() *Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		return &Status{Initialized: false, Message: err.Error()}
	}
	return c.statusLocked()
}

// Connect marks a network connected and notifies the server when possible.
func (c *Client) Connect(network string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		c.emitErrorLocked(ErrCodeNotInitialized, err.Error())
		return err
	}
	node, ok := config.GetNodes()[network]
	if !ok {
		err := fmt.Errorf("no such network")
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
		return err
	}
	if err := nmclient.SetNetworkConnected(network, true); err != nil {
		c.emitErrorLocked(ErrCodeConfig, err.Error())
		return err
	}
	node.Connected = true
	_ = nmclient.PublishNodeUpdate(&node)
	if c.sess != nil {
		_, _, user, tenant := c.sess.snapshot()
		_ = config.RememberDesiredNetwork(user, tenant, network)
	}
	device.NoteExitOverlayConnected()
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	return nil
}

// Disconnect marks a network disconnected and notifies the server when possible.
func (c *Client) Disconnect(network string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		c.emitErrorLocked(ErrCodeNotInitialized, err.Error())
		return err
	}
	node, ok := config.GetNodes()[network]
	if !ok {
		err := fmt.Errorf("no such network")
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
		return err
	}
	if err := nmclient.SetNetworkConnected(network, false); err != nil {
		c.emitErrorLocked(ErrCodeConfig, err.Error())
		return err
	}
	node.Connected = false
	_ = nmclient.PublishNodeUpdate(&node)
	if c.sess != nil {
		_, _, user, tenant := c.sess.snapshot()
		_ = config.ForgetDesiredNetwork(user, tenant, network)
	}
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	return nil
}
