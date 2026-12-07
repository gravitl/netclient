package nmclient

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/posture"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/scope"
)

// PublishHostUpdate sends a host update via the HTTP fallback API
// (PUT /api/v1/fallback/host/{id}). Portable for mobile and daemon.
func PublishHostUpdate(hu models.HostUpdate) error {
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return errors.New("server config not found")
	}
	host := config.Netclient()
	if host == nil {
		return fmt.Errorf("no configured host found")
	}
	token, err := auth.AuthenticateWithOptions(server, host, auth.AuthenticateOptions{
		CleanupOnUnauthorized: false,
	})
	if err != nil {
		return err
	}
	hu.Host = host.Host
	posture.ApplyIdentity(&hu.Host)

	url := fmt.Sprintf("https://%s/api/v1/fallback/host/%s", server.API, host.ID.String())
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	auth.ApplyAPIHeaders(headers, token, host)
	headers.Set(scope.HeaderTenantID, host.TenantID)
	_, err = ncutils.SendRequest(http.MethodPut, url, headers, hu)
	return err
}

// PublishCheckIn pings the server with a CheckIn host update.
func PublishCheckIn() error {
	return PublishHostUpdate(models.HostUpdate{Action: models.CheckIn})
}
