package uiapi

import (
	"errors"

	"github.com/gravitl/netmaker/models"
)

type HandlerDeps struct {
	RegisterSession           func(server, username, authToken, password, tenantID string) error
	// ReleaseSession tears down tunnels. When unregisterHost is true (user/tenant
	// handoff on PUT /session), also DELETE the host under the current session
	// JWT so the next Desktop login can enroll a different user/tenant.
	// Normal logout passes unregisterHost=false so enrollment survives re-login.
	ReleaseSession func(clearServer bool, unregisterHost bool) error
	ApplyRegistrationReset       func() <-chan struct{}
	RegistrationResetPending     func() bool
	RegistrationEnrollmentPending func() bool
	Connect                      func(network string) error
	Disconnect                func(network string) error
	IsRegistered              func(server string) bool
	FetchNetworks             func(server, token string) ([]models.DeviceNetwork, error)
	JoinNetwork               func(network, server, token string) (joinStatus string, err error)
	LeaveNetwork              func(network, server, token string) error
	CancelJoin                func(network, server, token string) error
	RequestJIT                func(network, server, token, reason string) error
	Sync                      func(token string) error
	ListExitNodes             func(network, server, token string) ([]models.DeviceExitNode, error)
	GetSelectedExitNode       func(network, server, token string) (*models.DeviceExitNode, error)
	SelectExitNode            func(network, server, token, egressID string) (*models.DeviceExitNode, error)
	SelectNearestExitNode     func(network, server, token string) (*models.DeviceExitNode, error)
	NetworkRequiresAutoExit   func(network, server, token string) (bool, error)
	RestoreDesiredConnections func(username, tenantID string) error
	// EndSessionRelease clears the logout Connected-suppress latch. Called after
	// setSession so skip-restore logins (empty desired) still allow Connect to stick.
	EndSessionRelease func()
}

var deps HandlerDeps

// SetHandlers wires netclient operations into the desktop API layer.
func SetHandlers(d HandlerDeps) {
	deps = d
}

func registerSession(server, username, authToken, password, tenantID string) error {
	if deps.RegisterSession == nil {
		return errHandlersNotConfigured
	}
	return deps.RegisterSession(server, username, authToken, password, tenantID)
}

func releaseSessionFn(clearServer bool, unregisterHost bool) error {
	if deps.ReleaseSession == nil {
		return errHandlersNotConfigured
	}
	return deps.ReleaseSession(clearServer, unregisterHost)
}

func applyRegistrationReset() <-chan struct{} {
	if deps.ApplyRegistrationReset == nil {
		return nil
	}
	return deps.ApplyRegistrationReset()
}

func registrationResetPending() bool {
	if deps.RegistrationResetPending == nil {
		return false
	}
	return deps.RegistrationResetPending()
}

func registrationEnrollmentPending() bool {
	if deps.RegistrationEnrollmentPending == nil {
		return false
	}
	return deps.RegistrationEnrollmentPending()
}

func connectNetwork(network string) error {
	if deps.Connect == nil {
		return errHandlersNotConfigured
	}
	return deps.Connect(network)
}

func disconnectNetwork(network string) error {
	if deps.Disconnect == nil {
		return errHandlersNotConfigured
	}
	return deps.Disconnect(network)
}

func fetchNetworks(server, token string) ([]models.DeviceNetwork, error) {
	if deps.FetchNetworks == nil {
		return nil, errHandlersNotConfigured
	}
	return deps.FetchNetworks(server, token)
}

func joinNetwork(network, server, token string) (string, error) {
	if deps.JoinNetwork == nil {
		return "", errHandlersNotConfigured
	}
	return deps.JoinNetwork(network, server, token)
}

func leaveNetwork(network, server, token string) error {
	if deps.LeaveNetwork == nil {
		return errHandlersNotConfigured
	}
	return deps.LeaveNetwork(network, server, token)
}

func cancelJoin(network, server, token string) error {
	if deps.CancelJoin == nil {
		return errHandlersNotConfigured
	}
	return deps.CancelJoin(network, server, token)
}

func requestJIT(network, server, token, reason string) error {
	if deps.RequestJIT == nil {
		return errHandlersNotConfigured
	}
	return deps.RequestJIT(network, server, token, reason)
}

func syncDevice(token string) error {
	if deps.Sync == nil {
		return errHandlersNotConfigured
	}
	return deps.Sync(token)
}

func listExitNodes(network, server, token string) ([]models.DeviceExitNode, error) {
	if deps.ListExitNodes == nil {
		return nil, errHandlersNotConfigured
	}
	return deps.ListExitNodes(network, server, token)
}

func getSelectedExitNode(network, server, token string) (*models.DeviceExitNode, error) {
	if deps.GetSelectedExitNode == nil {
		return nil, errHandlersNotConfigured
	}
	return deps.GetSelectedExitNode(network, server, token)
}

func selectExitNode(network, server, token, egressID string) (*models.DeviceExitNode, error) {
	if deps.SelectExitNode == nil {
		return nil, errHandlersNotConfigured
	}
	return deps.SelectExitNode(network, server, token, egressID)
}

func selectNearestExitNode(network, server, token string) (*models.DeviceExitNode, error) {
	if deps.SelectNearestExitNode == nil {
		return nil, errHandlersNotConfigured
	}
	return deps.SelectNearestExitNode(network, server, token)
}

func networkRequiresAutoExit(network, server, token string) (bool, error) {
	if deps.NetworkRequiresAutoExit == nil {
		return false, nil
	}
	return deps.NetworkRequiresAutoExit(network, server, token)
}

func restoreDesiredConnections(username, tenantID string) error {
	if deps.RestoreDesiredConnections == nil {
		return nil
	}
	return deps.RestoreDesiredConnections(username, tenantID)
}

func endSessionRelease() {
	if deps.EndSessionRelease != nil {
		deps.EndSessionRelease()
	}
}

func isRegistered(server string) bool {
	if deps.IsRegistered == nil {
		return isRegisteredToServer()
	}
	return deps.IsRegistered(server)
}

var errHandlersNotConfigured = errors.New("desktop API handlers not configured")
