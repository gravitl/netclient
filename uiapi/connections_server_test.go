package uiapi

import (
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetCurrServerNameDoesNotFallbackToSoleServer(t *testing.T) {
	prevServers := config.Servers
	prevCurr := config.CurrServer
	defer func() {
		config.Servers = prevServers
		config.CurrServer = prevCurr
	}()

	config.Servers = map[string]config.Server{
		"nm.example.nip.io": {
			Name: "nm.example.nip.io",
			ServerConfig: models.ServerConfig{
				Server:  "nm.example.nip.io",
				API:     "api.nm.example.nip.io:443",
				APIHost: "api.nm.example.nip.io",
			},
		},
	}
	config.CurrServer = ""

	assert.Empty(t, getCurrServerName())
	assert.Equal(t, "nm.example.nip.io", config.ResolveServerKey(""))
}

func TestCurrentServerAPIEmptyWhenCurrServerCleared(t *testing.T) {
	prevServers := config.Servers
	prevCurr := config.CurrServer
	defer func() {
		config.Servers = prevServers
		config.CurrServer = prevCurr
	}()

	// MSP-shaped: one servers.json entry left after Settings clear.
	config.Servers = map[string]config.Server{
		"msp.example.com": {
			Name: "msp.example.com",
			ServerConfig: models.ServerConfig{
				Server:  "msp.example.com",
				API:     "api.msp.example.com:443",
				APIHost: "api.msp.example.com",
			},
		},
	}
	config.CurrServer = ""

	assert.Empty(t, currentServerAPI(""))
	assert.Empty(t, currentServerAPIHost(""))
	assert.Empty(t, configuredServerAPI(""))
}

func TestClearLocalNetworkStateForServerChangeWipesNodes(t *testing.T) {
	dir := t.TempDir()
	SetConfigPathForTest(dir)
	t.Cleanup(func() { SetConfigPathForTest("") })

	config.UpdateNodeMap("saas-net", config.Node{
		CommonNode: models.CommonNode{Network: "saas-net", Connected: true},
	})
	require.Equal(t, 1, len(config.GetNodes()))

	clearLocalNetworkStateForServerChange("test")
	assert.Empty(t, config.GetNodes(), "SaaS nodes must not survive CurrServer change")
}
