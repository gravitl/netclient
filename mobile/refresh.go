package mobile

import (
	"time"

	"github.com/gravitl/netclient/nmclient"
)

// Refresh pulls the latest host configuration from the Netmaker server.
func (c *Client) Refresh() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		c.emitErrorLocked(ErrCodeNotInitialized, err.Error())
		return err
	}
	if err := c.refreshLocked(); err != nil {
		c.emitErrorLocked(ErrCodeNetwork, err.Error())
		return err
	}
	c.notifyStatusLocked()
	c.notifyTunnelLocked()
	return nil
}

func (c *Client) refreshLocked() error {
	_, _, err := nmclient.Pull(false, false, nmclient.ApplyPullHooks{})
	return err
}

// StartPeriodicRefresh begins a background Pull loop. intervalSeconds <= 0
// defaults to 60. No-op if a refresh loop is already running.
func (c *Client) StartPeriodicRefresh(intervalSeconds int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.initialized || c.stopRefresh != nil {
		return
	}
	if intervalSeconds <= 0 {
		intervalSeconds = 60
	}
	stop := make(chan struct{})
	c.stopRefresh = stop
	go func() {
		ticker := time.NewTicker(time.Duration(intervalSeconds) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = c.Refresh()
			}
		}
	}()
}
