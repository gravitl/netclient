package functions

import (
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/posture"
	"github.com/gravitl/netmaker/schema"
)

var sampleIdentity = posture.ApplyIdentity
var writeIdentityConfig = config.WriteNetclientConfig

// UpdateHostFromServer merges a server host payload into local config. Posture
// identity fields are never taken from the server; they are restored from local
// config and then refreshed from the machine.
func UpdateHostFromServer(host *schema.Host) (resetInterface, restart, sendHostUpdate bool) {
	resetInterface, restart, sendHostUpdate = config.UpdateHost(host)
	if _, changed := refreshHostIdentity(); changed {
		_ = writeIdentityConfig()
	}
	return resetInterface, restart, sendHostUpdate
}

// refreshHostIdentity updates the in-memory config. Callers persist changes.
func refreshHostIdentity() (schema.Host, bool) {
	before := config.HostIdentity()
	var sample schema.Host
	sampleIdentity(&sample)
	return config.MergeHostIdentity(before, sample)
}
