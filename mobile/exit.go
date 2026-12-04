package mobile

import (
	"fmt"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netmaker/models"
)

// ExitNode is a gomobile-friendly exit node.
type ExitNode struct {
	EgressID        string
	Name            string
	Network         string
	CountryCode     string
	Selected        bool
	Status          bool
	LatencyMs       int64
	Nearest         bool
	RoutingHostName string
}

// ExitNodeList is a gomobile-friendly list of exit nodes.
type ExitNodeList struct {
	items []*ExitNode
}

// Len returns the count.
func (l *ExitNodeList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.items)
}

// Get returns the item at i.
func (l *ExitNodeList) Get(i int) *ExitNode {
	if l == nil || i < 0 || i >= len(l.items) {
		return nil
	}
	return l.items[i]
}

func exitNodeFromModel(n models.DeviceExitNode) *ExitNode {
	return &ExitNode{
		EgressID:        n.EgressID,
		Name:            n.Name,
		Network:         n.Network,
		CountryCode:     n.CountryCode,
		Selected:        n.Selected,
		Status:          n.Status,
		LatencyMs:       n.LatencyMs,
		Nearest:         n.Nearest,
		RoutingHostName: n.RoutingHostName,
	}
}

// ListExitNodes lists exit nodes for a network (device API), with overlay latency.
func (c *Client) ListExitNodes(network string) *ExitNodeList {
	list := &ExitNodeList{items: make([]*ExitNode, 0)}
	_, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return list
	}
	nodes, err := device.ListExitNodes(device.ListExitNodesOptions{
		Options:          mobileDeviceOpts,
		RequireConnected: true,
	}, network, token)
	if err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return list
	}
	nodes = device.AttachOverlayLatencies(network, nodes, device.AttachOverlayLatenciesOptions{})
	for _, n := range nodes {
		list.items = append(list.items, exitNodeFromModel(n))
	}
	return list
}

// GetSelectedExitNode returns the selected exit, or nil.
func (c *Client) GetSelectedExitNode(network string) *ExitNode {
	_, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return nil
	}
	node, err := device.GetSelectedExitNode(mobileDeviceOpts, network, token, true)
	if err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return nil
	}
	if node == nil {
		return nil
	}
	return exitNodeFromModel(*node)
}

// SelectExitNode selects an exit node (empty egressID clears).
func (c *Client) SelectExitNode(network, egressID string) (*ExitNode, error) {
	_, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return nil, err
	}
	user, tenant := "", ""
	if c.sess != nil {
		_, _, user, tenant = c.sess.snapshot()
	}
	if egressID == "" {
		_ = config.ClearDesiredExitNode(user, tenant)
	} else {
		_ = config.SetDesiredExitNode(user, tenant, network, egressID)
	}
	node, err := device.SelectExitNode(mobileDeviceOpts, network, token, egressID, true)
	if err != nil {
		if egressID != "" {
			_ = config.ClearDesiredExitNode(user, tenant)
		}
		c.notifyError(ErrCodeNetwork, err.Error())
		return nil, err
	}
	if node == nil {
		_ = config.ClearDesiredExitNode(user, tenant)
		c.mu.Lock()
		c.notifyTunnelLocked()
		c.mu.Unlock()
		return nil, nil
	}
	_ = config.SetDesiredExitNode(user, tenant, network, node.EgressID)
	// Refresh peers so TunnelConfig picks up IGW AllowedIPs.
	_ = c.Refresh()
	return exitNodeFromModel(*node), nil
}

// SelectNearestExitNode picks and selects the nearest available exit.
func (c *Client) SelectNearestExitNode(network string) (*ExitNode, error) {
	_, token, err := c.requireSession()
	if err != nil {
		c.notifyError(ErrCodeNotEnrolled, err.Error())
		return nil, err
	}
	user, tenant := "", ""
	if c.sess != nil {
		_, _, user, tenant = c.sess.snapshot()
	}
	nodes, err := device.ListExitNodes(device.ListExitNodesOptions{
		Options:          mobileDeviceOpts,
		RequireConnected: true,
	}, network, token)
	if err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return nil, err
	}
	device.WaitExitOverlayProbeGrace()
	nodes = device.AttachOverlayLatencies(network, nodes, device.AttachOverlayLatenciesOptions{SkipGrace: true})
	node, err := device.SelectNearestExitNode(mobileDeviceOpts, network, token, nodes, nil)
	if err != nil {
		c.notifyError(ErrCodeNetwork, err.Error())
		return nil, err
	}
	if node == nil {
		return nil, fmt.Errorf("no exit selected")
	}
	_ = config.SetDesiredAutoExitNode(user, tenant, network, node.EgressID)
	_ = c.Refresh()
	return exitNodeFromModel(*node), nil
}

// ClearExitNode clears the selected exit node.
func (c *Client) ClearExitNode(network string) error {
	_, err := c.SelectExitNode(network, "")
	return err
}
