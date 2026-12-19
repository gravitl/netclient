package functions

import (
	"strings"

	"golang.org/x/exp/slog"
)

// IsHostTenantAuthFailure reports SaaS/MSP API errors that mean the host's
// tenant context is invalid — continuing checkin/auto-relay only spam and
// HardRestart loops tear the WireGuard iface down.
func IsHostTenantAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "tenant not found") ||
		strings.Contains(msg, "tenant_not_found") ||
		strings.Contains(msg, "unauthorized")
}

// HandleHostTenantAuthFailure releases the Desktop session when the host API
// rejects tenant/auth. Returns true when the caller should skip HardRestart /
// further host work for this error. Headless: returns true for skip-restart
// without ForceLogout. Mid tenant-leave (DELETE_HOST ignore window): skip
// logout so Switch Tenant is not interrupted.
func HandleHostTenantAuthFailure(err error) bool {
	if !IsHostTenantAuthFailure(err) {
		return false
	}
	if InStaleDeleteHostGrace() {
		slog.Info("host tenant/auth failure during tenant leave; not forcing logout",
			"error", err)
		return true
	}
	if IsDesktopBuild() && callIsSessionActive() {
		slog.Warn("host API tenant/auth failure — releasing Desktop session",
			"error", err)
		callForceLogout()
	}
	return true
}
