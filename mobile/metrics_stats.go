package mobile

import (
	"github.com/gravitl/netclient/metrics"
)

// UpdateWireGuardRuntimeConfig feeds a WireGuard UAPI config dump (from
// WireGuardKit getRuntimeConfiguration) into the metrics peer-stats cache so
// Collect can report rx/tx/handshake without wgctrl.
func (c *Client) UpdateWireGuardRuntimeConfig(uapi string) {
	if c == nil {
		return
	}
	metrics.ApplyUAPIConfig(uapi)
}

// ClearWireGuardRuntimeStats clears cached userspace peer stats (e.g. on tunnel stop).
func (c *Client) ClearWireGuardRuntimeStats() {
	if c == nil {
		return
	}
	metrics.ClearPeerStats()
}
