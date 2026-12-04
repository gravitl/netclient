package device

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/models"
)

// FetchNetworks returns networks visible to the user for this device.
func FetchNetworks(opts Options, server, token string) ([]models.DeviceNetwork, error) {
	if server != "" && config.CurrServer != server {
		_ = config.SetCurrServerCtxInFile(server)
		config.CurrServer = server
	}
	resp, err := RequestWithHost(opts, http.MethodGet, "/api/v1/device/networks", token, nil, true, 0)
	if err != nil {
		return nil, err
	}
	var networks []models.DeviceNetwork
	if err := DecodeResponse(resp, &networks); err != nil {
		return nil, err
	}
	return networks, nil
}

// NetworkRequiresAutoExit reports whether the network forces auto exit selection.
func NetworkRequiresAutoExit(opts Options, network, server, token string) (bool, error) {
	if token == "" || network == "" {
		return false, nil
	}
	networks, err := FetchNetworks(opts, server, token)
	if err != nil {
		return false, err
	}
	for _, n := range networks {
		if n.NetworkID == network {
			return n.AutoSelectExitNode, nil
		}
	}
	return false, nil
}

// JoinNetwork registers the host on a network via the device API.
// Returns join status: "joined" or pending.
func JoinNetwork(opts Options, network, token string) (string, error) {
	resp, err := Request(opts, http.MethodPost, "/api/v1/device/networks/"+network+"/join", token, nil)
	if err != nil {
		var statusErr ncutils.ErrStatusNotOk
		if errors.As(err, &statusErr) && statusErr.Status == http.StatusAccepted {
			return models.DeviceJoinStatusPending, nil
		}
		return "", err
	}
	var result models.DeviceJoinResult
	if err := DecodeResponse(resp, &result); err != nil {
		return "", err
	}
	if result.Status == "" {
		return "joined", nil
	}
	return result.Status, nil
}

// LeaveNetwork removes the host from a network via the device API.
func LeaveNetwork(opts Options, network, token string) error {
	resp, err := Request(opts, http.MethodDelete, "/api/v1/device/networks/"+network+"/leave", token, nil)
	if err != nil {
		return err
	}
	return DecodeResponse(resp, nil)
}

// CancelJoin cancels a pending join approval request.
func CancelJoin(opts Options, network, token string) error {
	resp, err := Request(opts, http.MethodDelete, "/api/v1/device/networks/"+network+"/cancel", token, nil)
	if err != nil {
		return err
	}
	return DecodeResponse(resp, nil)
}

// RequestJIT submits a JIT access request.
func RequestJIT(opts Options, network, token, reason string) error {
	path := "/api/v1/jit_user/request?network=" + url.QueryEscape(network)
	_, err := RequestWithHost(opts, http.MethodPost, path, token, struct {
		Reason string `json:"reason"`
	}{Reason: reason}, false, 0)
	return err
}

// CheckNetworkAccess returns JIT/blocked errors for a network, or nil if usable.
func CheckNetworkAccess(opts Options, network, server, token string) error {
	nets, err := FetchNetworks(opts, server, token)
	if err != nil {
		return err
	}
	for _, n := range nets {
		if n.NetworkID != network {
			continue
		}
		if n.Status == "blocked" {
			return ErrDeviceBlocked
		}
		if n.Status == "jit_required" || (n.JITAppliesToUser && !n.HasJITAccess) {
			return ErrJITAccessRequired
		}
		return nil
	}
	return nil
}

// NetworkLocallyConnected reports whether the network is marked connected locally.
func NetworkLocallyConnected(network string) bool {
	if network == "" {
		return false
	}
	node, ok := config.GetNodes()[network]
	return ok && node.Connected
}
