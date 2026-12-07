package device

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

// ConfigureServerAPI seeds servers.json with a dialable API host before device
// HTTP calls (same role as desktop POST /server → UpsertPartialServer).
// serverInput may be api.<domain> or a bare domain; the map key is always the
// bare domain. Returns that domain key.
func ConfigureServerAPI(serverInput string) (string, error) {
	host := config.NormalizeServerHost(serverInput)
	if host == "" {
		return "", fmt.Errorf("server is required")
	}
	domain := strings.TrimPrefix(host, "api.")
	api := config.NormalizeServerAPI(host)
	if existing := config.GetServer(domain); existing != nil {
		api = config.PreferExistingServerAPI(existing.API, api)
	}
	if !config.IsUsableServerAPI(api, domain) {
		return "", fmt.Errorf("server API host not configured")
	}
	if err := config.UpsertPartialServer(domain, api); err != nil {
		return "", err
	}
	config.CurrServer = domain
	_ = config.SetCurrServerCtxInFile(domain)
	return domain, nil
}

// EnsureRegisterServerConf fills missing broker/API fields and normalizes server identity.
func EnsureRegisterServerConf(opts Options, resp *models.RegisterResponse, server, token string) error {
	if resp == nil {
		return fmt.Errorf("empty register response")
	}
	domain := config.NormalizeServerHost(server)
	if domain == "" {
		domain = config.NormalizeServerHost(resp.ServerConf.API)
	}
	if domain == "" {
		domain = config.NormalizeServerHost(resp.ServerConf.Server)
	}
	if domain == "" {
		return fmt.Errorf("server not configured")
	}

	preservedAPI := ""
	if existing := config.GetServer(domain); existing != nil {
		if config.IsUsableServerAPI(existing.API, domain) {
			preservedAPI = config.NormalizeServerAPI(existing.API)
		}
	}

	if resp.ServerConf.API == "" || resp.ServerConf.Broker == "" {
		fetched, err := fetchServerConfig(opts, domain, token)
		if err != nil {
			return fmt.Errorf("failed to fetch server config: %w", err)
		}
		if resp.ServerConf.Broker == "" {
			resp.ServerConf.Broker = fetched.Broker
		}
		if resp.ServerConf.API == "" {
			resp.ServerConf.API = fetched.API
		}
		if resp.ServerConf.Server == "" {
			resp.ServerConf.Server = fetched.Server
		}
	}

	api := config.PreferExistingServerAPI(preservedAPI, resp.ServerConf.API)
	if !config.IsUsableServerAPI(api, domain) {
		return fmt.Errorf("server API host not configured")
	}
	resp.ServerConf.API = api
	resp.ServerConf.Server = domain
	return nil
}

func fetchServerConfig(opts Options, server, token string) (models.ServerConfig, error) {
	api := ""
	if srv := config.GetServer(server); srv != nil {
		api = srv.API
		if !config.IsUsableServerAPI(api, server) && srv.APIHost != "" {
			api = srv.APIHost
		}
	}
	api = config.NormalizeServerAPI(api)
	if !config.IsUsableServerAPI(api, server) {
		return models.ServerConfig{}, fmt.Errorf("server API host not configured")
	}
	url := fmt.Sprintf("%s/api/server/getserverinfo", config.APIBaseURL(api))
	headers := make(http.Header)
	headers.Set("Authorization", "Bearer "+token)
	headers.Set("X-Application-Name", opts.appName())
	respBytes, err := ncutils.SendRequest(http.MethodGet, url, headers, nil)
	if err != nil {
		return models.ServerConfig{}, err
	}
	var cfg models.ServerConfig
	if err := json.Unmarshal(respBytes.Bytes(), &cfg); err != nil {
		return models.ServerConfig{}, err
	}
	return cfg, nil
}

// RegisterOptions controls device registration side effects.
type RegisterOptions struct {
	Options
	Host schema.Host
	// AfterApply runs after config is written (desktop uses this for daemon reset hooks).
	AfterApply func(resp *models.RegisterResponse)
}

// Register registers the host via POST /api/v1/device/register using a user JWT,
// then applies the response to local config via nmclient (no daemon restart).
func Register(server, token string, regOpts RegisterOptions) error {
	domain, err := ConfigureServerAPI(server)
	if err != nil {
		return err
	}
	server = domain
	host := regOpts.Host
	if host.ID == uuid.Nil {
		prepared, err := nmclient.PrepareHostForRegistration()
		if err != nil {
			return fmt.Errorf("error when checking host values - %w", err)
		}
		host = prepared.Host
	}
	resp, err := Request(regOpts.Options, http.MethodPost, "/api/v1/device/register", token, host)
	if err != nil {
		return err
	}
	registerResponse, err := DecodeRegisterResponse(resp)
	if err != nil {
		return err
	}
	if err := EnsureRegisterServerConf(regOpts.Options, &registerResponse, server, token); err != nil {
		return err
	}
	config.CurrServer = registerResponse.ServerConf.Server
	_ = config.SetCurrServerCtxInFile(config.CurrServer)
	if err := nmclient.ApplyRegisterResponse(&registerResponse); err != nil {
		return err
	}
	if regOpts.AfterApply != nil {
		regOpts.AfterApply(&registerResponse)
	}
	return nil
}
