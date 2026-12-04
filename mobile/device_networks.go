package mobile

import (
	"fmt"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
)

// DeviceNetwork is a gomobile-friendly network from the device API.
type DeviceNetwork struct {
	NetworkID          string
	DisplayName        string
	Joined             bool
	Connected          bool
	Pending            bool
	Status             string
	AutoSelectExitNode bool
	ApprovalRequired   bool
	JITAppliesToUser   bool
	HasJITAccess       bool
}

// DeviceNetworkList is a gomobile-friendly list.
type DeviceNetworkList struct {
	items []*DeviceNetwork
}

// Len returns the count.
func (l *DeviceNetworkList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.items)
}

// Get returns the item at i.
func (l *DeviceNetworkList) Get(i int) *DeviceNetwork {
	if l == nil || i < 0 || i >= len(l.items) {
		return nil
	}
	return l.items[i]
}

// FetchDeviceNetworks lists networks for the logged-in user (device API).
func (c *Client) FetchDeviceNetworks() *DeviceNetworkList {
	list := &DeviceNetworkList{items: make([]*DeviceNetwork, 0)}
	server, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return list
	}
	nets, err := device.FetchNetworks(mobileDeviceOpts, server, token)
	if err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return list
	}
	for _, n := range nets {
		list.items = append(list.items, deviceNetworkFromModel(n))
	}
	return list
}

func deviceNetworkFromModel(n models.DeviceNetwork) *DeviceNetwork {
	return &DeviceNetwork{
		NetworkID:          n.NetworkID,
		DisplayName:        n.DisplayName,
		Joined:             n.Joined,
		Connected:          n.Connected,
		Pending:            n.Pending,
		Status:             n.Status,
		AutoSelectExitNode: n.AutoSelectExitNode,
		ApprovalRequired:   n.ApprovalRequired,
		JITAppliesToUser:   n.JITAppliesToUser,
		HasJITAccess:       n.HasJITAccess,
	}
}

// JoinDeviceNetwork joins a network via the device API, then pulls config.
func (c *Client) JoinDeviceNetwork(network string) (string, error) {
	server, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return "", err
	}
	_ = server
	status, err := device.JoinNetwork(mobileDeviceOpts, network, token)
	if err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return "", err
	}
	if status == models.DeviceJoinStatusPending {
		return status, nil
	}
	if _, _, err := nmclient.Pull(true, false, nmclient.ApplyPullHooks{}); err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return status, err
	}
	c.mu.Lock()
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	c.mu.Unlock()
	if status == "" {
		return "joined", nil
	}
	return status, nil
}

// LeaveDeviceNetwork leaves a network via the device API and removes local state.
func (c *Client) LeaveDeviceNetwork(network string) error {
	_, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return err
	}
	if err := device.LeaveNetwork(mobileDeviceOpts, network, token); err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return err
	}
	_ = nmclient.LeaveNetwork(network)
	if c.sess != nil {
		_, _, user, tenant := c.sess.snapshot()
		_ = config.ForgetDesiredNetwork(user, tenant, network)
	}
	c.mu.Lock()
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	c.mu.Unlock()
	return nil
}

// CancelDeviceJoin cancels a pending join request.
func (c *Client) CancelDeviceJoin(network string) error {
	_, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return err
	}
	if err := device.CancelJoin(mobileDeviceOpts, network, token); err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return err
	}
	return nil
}

// RequestJIT requests JIT access for a network.
func (c *Client) RequestJIT(network, reason string) error {
	_, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return err
	}
	if err := device.RequestJIT(mobileDeviceOpts, network, token, reason); err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return err
	}
	return nil
}

// ConnectDevice joins if needed (device API), marks connected, and emits TunnelConfig.
func (c *Client) ConnectDevice(network string) error {
	server, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return err
	}
	if err := device.CheckNetworkAccess(mobileDeviceOpts, network, server, token); err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return err
	}
	if _, ok := config.GetNodes()[network]; !ok {
		status, err := device.JoinNetwork(mobileDeviceOpts, network, token)
		if err != nil {
			c.notifyError(ErrCodeNetwork, err.Error())
			return err
		}
		if status != "joined" && status != "" && status != models.DeviceJoinStatusPending {
			err := fmt.Errorf("unexpected join status: %s", status)
			c.notifyError(ErrCodeNetwork, err.Error())
			return err
		}
		if status == models.DeviceJoinStatusPending {
			return device.ErrApprovalPending
		}
		if _, _, err := nmclient.Pull(true, false, nmclient.ApplyPullHooks{}); err != nil {
			c.notifyError(ErrCodeNetwork, err.Error())
			return err
		}
	}
	return c.Connect(network)
}

// NetworkRequiresAutoExit reports whether the server forces auto exit on connect.
func (c *Client) NetworkRequiresAutoExit(network string) bool {
	server, token, err := c.requireSession()
	if err != nil {
		return false
	}
	ok, err := device.NetworkRequiresAutoExit(mobileDeviceOpts, network, server, token)
	if err != nil {
		return false
	}
	return ok
}
