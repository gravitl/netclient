package nmclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/scope"
)

// FetchPeerInfo GETs /api/v1/host/{id}/peer_info for metrics collection.
func FetchPeerInfo() (models.HostPeerInfo, error) {
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return models.HostPeerInfo{}, errors.New("server is nil")
	}
	host := config.Netclient()
	if host == nil {
		return models.HostPeerInfo{}, errors.New("host not configured")
	}
	token, err := auth.AuthenticateWithOptions(server, host, auth.AuthenticateOptions{
		CleanupOnUnauthorized: false,
	})
	if err != nil {
		return models.HostPeerInfo{}, fmt.Errorf("auth failed: %w", err)
	}

	url := fmt.Sprintf("https://%s/api/v1/host/%s/peer_info", server.API, host.ID.String())
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	auth.ApplyAPIHeaders(headers, token, host)
	headers.Set(scope.HeaderTenantID, host.TenantID)
	respBytes, err := ncutils.SendRequest(http.MethodGet, url, headers, nil)
	if err != nil {
		return models.HostPeerInfo{}, err
	}

	var resp models.SuccessResponse
	if err := json.Unmarshal(respBytes.Bytes(), &resp); err != nil {
		return models.HostPeerInfo{}, err
	}
	var peerInfo models.HostPeerInfo
	b, err := json.Marshal(resp.Response)
	if err != nil {
		return models.HostPeerInfo{}, err
	}
	if err := json.Unmarshal(b, &peerInfo); err != nil {
		return models.HostPeerInfo{}, err
	}
	return peerInfo, nil
}
