package functions

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsHostTenantAuthFailure(t *testing.T) {
	assert.False(t, IsHostTenantAuthFailure(nil))
	assert.False(t, IsHostTenantAuthFailure(errors.New("connection refused")))
	assert.True(t, IsHostTenantAuthFailure(errors.New("tenant not found")))
	assert.True(t, IsHostTenantAuthFailure(errors.New("failed to fetch peer info: Tenant Not Found")))
	assert.True(t, IsHostTenantAuthFailure(errors.New("unauthorized")))
}

func TestHandleHostTenantAuthFailureSkipsLogoutInLeaveGrace(t *testing.T) {
	ArmIgnoreStaleDeleteHost("tenant-a", "host-1")
	t.Cleanup(func() {
		deleteHostGuardMu.Lock()
		ignoreDeleteHostUntil = 0
		ignoredTenantID = ""
		ignoredHostID = ""
		deleteHostGuardMu.Unlock()
	})
	assert.True(t, InStaleDeleteHostGrace())
	assert.True(t, HandleHostTenantAuthFailure(errors.New("tenant not found")),
		"still skip HardRestart during leave")
	assert.True(t, InStaleDeleteHostGrace(), "leave grace must remain armed")
}
