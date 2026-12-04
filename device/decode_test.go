package device

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeDeviceNetworksWrappedResponse(t *testing.T) {
	body := []byte(`{
		"Code": 200,
		"Message": "fetched device networks",
		"Response": [{
			"network_id": "netmaker",
			"display_name": "netmaker",
			"joined": false,
			"connected": false,
			"pending": false,
			"status": "available",
			"approval_required": false,
			"jit_enabled": false,
			"jit_applies_to_user": false,
			"has_jit_access": true,
			"jit_pending_request": false
		}]
	}`)
	var networks []models.DeviceNetwork
	err := DecodeResponse(body, &networks)
	require.NoError(t, err)
	require.Len(t, networks, 1)
	assert.Equal(t, "netmaker", networks[0].NetworkID)
	assert.Equal(t, "available", networks[0].Status)
}

func TestDecodeDeviceRegisterResponseWrappedHost(t *testing.T) {
	hostID := uuid.New()
	inner, err := json.Marshal(registerPayload{
		Host: schema.Host{ID: hostID, Name: "test-host"},
	})
	require.NoError(t, err)
	body, err := json.Marshal(successResponse{
		Code:     200,
		Message:  "ok",
		Response: inner,
	})
	require.NoError(t, err)

	registerResponse, err := DecodeRegisterResponse(body)
	require.NoError(t, err)
	assert.Equal(t, hostID, registerResponse.RequestedHost.ID)
	assert.Equal(t, "test-host", registerResponse.RequestedHost.Name)
}

func TestEnsureRegisterServerConfFillsMissingFields(t *testing.T) {
	resp := models.RegisterResponse{
		ServerConf: models.ServerConfig{
			API:    "api.example.com",
			Broker: "broker.example.com",
			Server: "internal-name",
		},
	}
	err := EnsureRegisterServerConf(Options{}, &resp, "api.example.com", "token")
	require.NoError(t, err)
	assert.Equal(t, "api.example.com", resp.ServerConf.Server)
	assert.Equal(t, "api.example.com:443", resp.ServerConf.API)
}

func TestEnsureRegisterServerConfPreservesPortedAPI(t *testing.T) {
	config.Servers = map[string]config.Server{
		"api.example.com": {
			Name: "api.example.com",
			ServerConfig: models.ServerConfig{
				API: "api.example.com:8443",
			},
		},
	}
	t.Cleanup(func() { config.Servers = make(map[string]config.Server) })

	resp := models.RegisterResponse{
		ServerConf: models.ServerConfig{
			API:    "api.example.com",
			Broker: "broker.example.com",
		},
	}
	err := EnsureRegisterServerConf(Options{}, &resp, "api.example.com", "token")
	require.NoError(t, err)
	assert.Equal(t, "api.example.com", resp.ServerConf.Server)
	assert.Equal(t, "api.example.com:8443", resp.ServerConf.API)
}

func TestPickNearestAvailableExitNode(t *testing.T) {
	nodes := []models.DeviceExitNode{
		{EgressID: "a", Status: true, LatencyMs: 50},
		{EgressID: "b", Status: true, LatencyMs: 20},
		{EgressID: "c", Status: false, LatencyMs: 1},
	}
	pick, ok := PickNearestAvailableExitNode(nodes, nil)
	require.True(t, ok)
	assert.Equal(t, "b", pick.EgressID)
}
