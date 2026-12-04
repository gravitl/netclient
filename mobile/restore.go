package mobile

import (
	"strings"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/device"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

const (
	exitReselectAttempts = 5
	exitReselectInterval = 2 * time.Second
)

// RestoreDesiredConnections reconnects networks and exit intent from
// desired_connections.json after login. It updates config + TunnelConfig only
// (no host WireGuard Create / daemon restart).
func (c *Client) RestoreDesiredConnections() error {
	if err := c.requireInit(); err != nil {
		return err
	}
	_, token, user, tenant := c.session().snapshot()
	if token == "" {
		return nil
	}
	desired := config.GetDesiredNetworks(user, tenant)
	if len(desired) == 0 && !device.DesiredWantsIGW(user, tenant) {
		return nil
	}
	slog.Info("mobile restore desired connections", "user", user, "tenant", tenant, "networks", desired)

	for _, network := range desired {
		if err := device.CheckNetworkAccess(mobileDeviceOpts, network, config.CurrServer, token); err != nil {
			slog.Warn("restore: network access blocked", "network", network, "error", err)
			continue
		}
		if _, ok := config.GetNodes()[network]; !ok {
			status, err := device.JoinNetwork(mobileDeviceOpts, network, token)
			if err != nil {
				slog.Warn("restore: join failed", "network", network, "error", err)
				continue
			}
			if status == models.DeviceJoinStatusPending {
				continue
			}
			if _, _, err := nmclient.Pull(true, false, nmclient.ApplyPullHooks{}); err != nil {
				slog.Warn("restore: pull after join", "network", network, "error", err)
				continue
			}
		}
		node, ok := config.GetNodes()[network]
		if !ok {
			continue
		}
		if node.Connected {
			continue
		}
		if err := nmclient.SetNetworkConnected(network, true); err != nil {
			slog.Warn("restore: connect failed", "network", network, "error", err)
			continue
		}
		node.Connected = true
		_ = nmclient.PublishNodeUpdate(&node)
		_ = config.RememberDesiredNetwork(user, tenant, network)
		device.NoteExitOverlayConnected()
	}

	if device.DesiredWantsIGW(user, tenant) {
		c.restoreExit(user, tenant, token, desired)
	}

	c.mu.Lock()
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	c.mu.Unlock()
	return nil
}

func (c *Client) restoreExit(user, tenant, token string, desired []string) {
	exitNetwork := strings.TrimSpace(config.GetDesiredExitNetwork(user, tenant))
	egressID := strings.TrimSpace(config.GetDesiredEgressID(user, tenant))
	autoExit := config.GetDesiredAutoExit(user, tenant)
	if !autoExit {
		if req, err := device.NetworkRequiresAutoExit(mobileDeviceOpts, exitNetwork, config.CurrServer, token); err == nil && req {
			autoExit = true
		}
	}
	if exitNetwork == "" && len(desired) > 0 {
		exitNetwork = desired[len(desired)-1]
	}
	if exitNetwork == "" {
		return
	}

	var lastErr error
	for attempt := 1; attempt <= exitReselectAttempts; attempt++ {
		if autoExit {
			nodes, err := device.ListExitNodes(device.ListExitNodesOptions{
				Options:          mobileDeviceOpts,
				RequireConnected: true,
				AllowDisconnected: true,
			}, exitNetwork, token)
			if err != nil {
				lastErr = err
			} else {
				nodes = device.AttachOverlayLatencies(exitNetwork, nodes, device.AttachOverlayLatenciesOptions{})
				node, err := device.SelectNearestExitNode(mobileDeviceOpts, exitNetwork, token, nodes, nil)
				if err == nil && node != nil {
					_ = config.SetDesiredAutoExitNode(user, tenant, exitNetwork, node.EgressID)
					_ = c.Refresh()
					return
				}
				lastErr = err
			}
		} else if egressID != "" {
			node, err := device.SelectExitNode(mobileDeviceOpts, exitNetwork, token, egressID, false)
			if err == nil && node != nil {
				_ = config.SetDesiredExitNode(user, tenant, exitNetwork, node.EgressID)
				_ = c.Refresh()
				return
			}
			lastErr = err
		} else {
			return
		}
		slog.Info("restore: exit re-select not ready", "attempt", attempt, "error", lastErr)
		time.Sleep(exitReselectInterval)
	}
	if lastErr != nil {
		slog.Warn("restore: failed to re-select exit", "network", exitNetwork, "error", lastErr)
	}
}
