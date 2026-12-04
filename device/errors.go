package device

import "errors"

// ErrJITAccessRequired is returned when connect/join is blocked pending JIT approval.
var ErrJITAccessRequired = errors.New("JIT access required: please request access from network admin")

// ErrApprovalPending is returned when a join request is awaiting admin approval.
var ErrApprovalPending = errors.New("host approval pending for network")

// ErrApprovalRequired is returned when the user must request join before connecting.
var ErrApprovalRequired = errors.New("host approval required for network")

// ErrDeviceBlocked is returned when posture checks block network access.
var ErrDeviceBlocked = errors.New("access blocked: this device doesn't meet security requirements")

// ErrNetworkNotConnected is returned when exit list/select requires a live mesh.
var ErrNetworkNotConnected = errors.New("connect to the network before choosing an exit node")
