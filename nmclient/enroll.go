// Package nmclient provides portable Netmaker HTTP and config-apply helpers
// shared by the host agent (functions) and the mobile SDK.
package nmclient

import (
	b64 "encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/posture"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/scope"
)

// ErrInvalidEnrollmentToken is returned when the enrollment token cannot be decoded.
var ErrInvalidEnrollmentToken = errors.New("invalid enrollment token")

// ParseEnrollmentToken decodes a base64 enrollment token.
func ParseEnrollmentToken(token string) (models.EnrollmentToken, error) {
	data, err := b64.StdEncoding.DecodeString(token)
	if err != nil {
		return models.EnrollmentToken{}, ErrInvalidEnrollmentToken
	}
	var serverData models.EnrollmentToken
	if err = json.Unmarshal(data, &serverData); err != nil {
		return models.EnrollmentToken{}, ErrInvalidEnrollmentToken
	}
	return serverData, nil
}

// EnsureHostIdentity fills name/ID/password on first join and persists the host.
func EnsureHostIdentity() error {
	host := config.Netclient()
	if host == nil {
		return errors.New("netclient config not loaded")
	}
	var shouldUpdateHost bool
	if len(config.CurrServer) == 0 {
		logger.Log(1, "performing first join")
		if len(host.Name) == 0 {
			if name, err := os.Hostname(); err == nil {
				host.Name = name
			} else {
				hostName := ncutils.RandomString(12)
				logger.Log(0, "host name not found, continuing with", hostName)
				host.Name = hostName
			}
			shouldUpdateHost = true
		}
		if host.ID == uuid.Nil {
			id, err := uuid.NewUUID()
			if err != nil {
				return err
			}
			host.ID = id
			shouldUpdateHost = true
		}
		if len(host.HostPass) == 0 {
			host.HostPass = ncutils.RandomString(32)
			shouldUpdateHost = true
		}
	}
	if shouldUpdateHost {
		config.UpdateNetclient(*host)
		return config.WriteNetclientConfig()
	}
	return nil
}

// PrepareHostForRegistration refreshes local interfaces and host identity fields.
func PrepareHostForRegistration() (*config.Config, error) {
	host := config.Netclient()
	if host == nil {
		return nil, errors.New("netclient config not loaded")
	}
	ip, err := ncutils.GetInterfaces()
	if err != nil {
		logger.Log(0, "failed to retrieve local interfaces", err.Error())
	} else if ip != nil {
		host.Interfaces = ip
	}
	if err := EnsureHostIdentity(); err != nil {
		return nil, err
	}
	host = config.Netclient()
	return host, nil
}

// RegisterWithServer posts the enrollment token and returns the server response
// without applying it to local config.
func RegisterWithServer(token string) (*models.RegisterResponse, error) {
	serverData, err := ParseEnrollmentToken(token)
	if err != nil {
		return nil, err
	}
	if existing := config.GetServerByAPIHost(serverData.Server); existing != nil &&
		existing.TenantID != "" && existing.TenantID != serverData.TenantID {
		return nil, fmt.Errorf("already joined to server %s under a different tenant; leave that server before joining a different tenant on it", existing.Name)
	}
	host, err := PrepareHostForRegistration()
	if err != nil {
		return nil, err
	}

	url := fmt.Sprintf("https://%s/api/v1/host/register/%s", serverData.Server, token)
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	headers.Set(scope.HeaderTenantID, serverData.TenantID)
	posture.ApplyIdentity(&host.Host)
	respBytes, err := ncutils.SendRequest(http.MethodPost, url, headers, host)
	if err != nil {
		if denyErr := auth.AsMDMDenied(err); errors.Is(denyErr, auth.ErrMDMDenied) {
			return nil, denyErr
		}
		return nil, fmt.Errorf("error registering with server: %w", err)
	}

	var registerResponse models.RegisterResponse
	if err := json.Unmarshal(respBytes.Bytes(), &registerResponse); err != nil {
		return nil, err
	}
	return &registerResponse, nil
}

// ApplyRegisterResponse writes enrollment results to local config. It does not
// restart any OS service.
func ApplyRegisterResponse(registerResponse *models.RegisterResponse) error {
	if registerResponse == nil {
		return errors.New("nil register response")
	}
	serverKey := config.NormalizeServerHost(registerResponse.ServerConf.Server)
	if serverKey == "" {
		serverKey = config.NormalizeServerHost(registerResponse.ServerConf.API)
	}
	if serverKey == "" {
		serverKey = config.NormalizeServerHost(config.CurrServer)
	}
	if serverKey == "" {
		return errors.New("register response missing server identity")
	}

	preservedAPI := ""
	if existing := config.GetServer(serverKey); existing != nil {
		if config.IsUsableServerAPI(existing.API, serverKey) {
			preservedAPI = config.NormalizeServerAPI(existing.API)
		}
	}
	api := config.PreferExistingServerAPI(preservedAPI, registerResponse.ServerConf.API)
	if !config.IsUsableServerAPI(api, serverKey) {
		return errors.New("register response missing usable server API host")
	}
	registerResponse.ServerConf.API = api
	registerResponse.ServerConf.Server = serverKey

	config.CurrServer = serverKey
	config.UpdateServerConfig(&registerResponse.ServerConf)
	config.SyncTenantID(registerResponse.RequestedHost.ID, registerResponse.ServerConf.TenantID)
	server := config.GetServer(serverKey)
	if server == nil {
		return errors.New("failed to save server: config not updated")
	}
	if err := config.SaveServer(serverKey, *server); err != nil {
		logger.Log(0, "failed to save server", err.Error())
		return err
	}
	config.UpdateHost(&registerResponse.RequestedHost)
	if err := config.WriteNetclientConfig(); err != nil {
		logger.Log(0, "failed to save netclient config after register", err.Error())
		return err
	}
	if err := config.SetCurrServerCtxInFile(serverKey); err != nil {
		logger.Log(0, "failed to save server context", err.Error())
		return err
	}
	nc := config.Netclient()
	owner := ""
	tenant := ""
	hostID := ""
	if nc != nil {
		owner = strings.TrimSpace(nc.OwnerUsername)
		tenant = strings.TrimSpace(nc.TenantID)
		hostID = nc.ID.String()
	}
	logger.Log(3, "register response applied server="+serverKey,
		"host="+hostID, "owner="+owner, "tenant="+tenant)
	return nil
}

// Enroll registers with a token and applies the response to local config.
// It never restarts an OS daemon and never calls os.Exit.
func Enroll(token string) error {
	resp, err := RegisterWithServer(token)
	if err != nil {
		return err
	}
	return ApplyRegisterResponse(resp)
}
