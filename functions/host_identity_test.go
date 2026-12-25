package functions

import (
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/stretchr/testify/assert"
)

func TestHostIdentityRefresh(t *testing.T) {
	previous := *config.Netclient()
	sample, write := sampleIdentity, writeIdentityConfig
	t.Cleanup(func() {
		sampleIdentity, writeIdentityConfig = sample, write
		config.UpdateNetclient(previous)
	})
	initial := schema.Host{EntraDeviceID: "fresh", SerialNumber: "board"}
	sampleIdentity = func(host *schema.Host) {
		config.SetEnablePQC(true)
		config.MergeHostIdentity(initial, schema.Host{SerialNumber: "product"})
		host.SerialNumber = "late"
		host.HardwareUUID = "hardware"
	}
	writes := 0
	writeIdentityConfig = func() error {
		writes++
		return nil
	}
	check := func(host schema.Host) {
		assert.Equal(t, "fresh", host.EntraDeviceID)
		assert.Equal(t, "product", host.SerialNumber)
		assert.Equal(t, "hardware", host.HardwareUUID)
	}

	config.UpdateNetclient(config.Config{Host: initial})
	update := models.HostUpdate{Host: schema.Host{EntraDeviceID: "old"}}
	check(buildHostUpdatePayload(update).Host)
	check(config.Netclient().Host)
	assert.True(t, config.Netclient().EnablePQC)
	assert.Equal(t, 1, writes)

	config.UpdateNetclient(config.Config{Host: initial})
	UpdateHostFromServer(nil)
	check(config.Netclient().Host)
	assert.True(t, config.Netclient().EnablePQC)
	assert.Equal(t, 2, writes)

	sampleIdentity = func(host *schema.Host) {
		host.SerialNumber = "product"
		host.HardwareUUID = "hardware"
	}
	stale := schema.Host{EntraDeviceID: "old", SerialNumber: "old", OS: "linux"}
	payload := buildHostUpdatePayload(models.HostUpdate{Host: stale})
	check(payload.Host)
	assert.Equal(t, "linux", payload.Host.OS)
	assert.Equal(t, 2, writes)
}
