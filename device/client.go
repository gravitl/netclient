// Package device provides portable Netmaker device APIs (user-JWT) shared by
// the desktop product layer and the mobile SDK. It does not import daemon,
// uiapi, wireguard, or functions.
package device

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/scope"
)

const (
	// AppDesktop is the X-Application-Name value for Electron desktop.
	AppDesktop = "netmaker-desktop"
	// AppMobile is the X-Application-Name value for mobile SDK clients.
	AppMobile = "netmaker-mobile"
	// HostIDHeader identifies the local host on device API requests.
	HostIDHeader = "X-Host-ID"
)

// Options controls device API HTTP behavior.
type Options struct {
	// AppName is sent as X-Application-Name. Defaults to AppDesktop.
	AppName string
}

func (o Options) appName() string {
	if strings.TrimSpace(o.AppName) == "" {
		return AppDesktop
	}
	return o.AppName
}

// ServerURL resolves the current server API base URL.
func ServerURL() (string, error) {
	srv := config.GetServer(config.CurrServer)
	api := ""
	if srv != nil {
		api = srv.API
		if !config.IsUsableServerAPI(api, config.CurrServer) && srv.APIHost != "" {
			api = srv.APIHost
		}
	}
	api = config.NormalizeServerAPI(api)
	if !config.IsUsableServerAPI(api, config.CurrServer) {
		return "", fmt.Errorf("server API host not configured")
	}
	return config.APIBaseURL(api), nil
}

// Request performs an authenticated device API call (with host id header).
func Request(opts Options, method, path, token string, data any) ([]byte, error) {
	return RequestWithHost(opts, method, path, token, data, true, 0)
}

// RequestWithHost performs a device API call, optionally omitting X-Host-ID.
func RequestWithHost(opts Options, method, path, token string, data any, includeHost bool, timeout time.Duration) ([]byte, error) {
	base, err := ServerURL()
	if err != nil {
		return nil, err
	}
	headers := make(http.Header)
	headers.Set("Authorization", "Bearer "+token)
	headers.Set("X-Application-Name", opts.appName())
	if includeHost {
		if host := config.Netclient(); host != nil {
			headers.Set(HostIDHeader, host.ID.String())
		}
	}
	if host := config.Netclient(); host != nil && host.TenantID != "" {
		headers.Set(scope.HeaderTenantID, host.TenantID)
	}
	if timeout > 0 {
		buf, err := ncutils.SendRequestOnce(method, base+path, headers, data, timeout)
		if err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	buf, err := ncutils.SendRequest(method, base+path, headers, data)
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
