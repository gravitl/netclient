package uiapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gravitl/netclient/config"
	nmConfig "github.com/gravitl/netmaker/config"
	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubCompatibleServerConfig makes PUT /session compatibility checks pass in tests.
func stubCompatibleServerConfig(t *testing.T, version string) {
	t.Helper()
	prev := fetchServerConfig
	t.Cleanup(func() { fetchServerConfig = prev })
	if version == "" {
		version = "v1.8.0"
	}
	fetchServerConfig = func(ctx context.Context, server, username, authToken, tenantID string) (nmConfig.ServerConfig, error) {
		return nmConfig.ServerConfig{Version: version}, nil
	}
}

func TestListNetworksHandler(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")

	SetHandlers(HandlerDeps{
		FetchNetworks: func(server, token string) ([]models.DeviceNetwork, error) {
			assert.Equal(t, "api.example.com", server)
			assert.Equal(t, "token-123", token)
			return []models.DeviceNetwork{{NetworkID: "net1", Status: "available"}}, nil
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/networks", nil)
	rec := httptest.NewRecorder()
	listNetworksHandler(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var networks []models.DeviceNetwork
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &networks))
	require.Len(t, networks, 1)
	assert.Equal(t, "net1", networks[0].NetworkID)
}

func TestJoinNetworkHandlerRequiresSession(t *testing.T) {
	clearSessionForTest()
	req := httptest.NewRequest(http.MethodPost, "/networks/net1/join", nil)
	req.SetPathValue("network", "net1")
	rec := httptest.NewRecorder()
	joinNetworkHandler(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	var body ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "session required", body.Message)
	assert.Equal(t, ErrCodeSessionRequired, body.Code)
}

func TestListNetworksHandlerRequiresSession(t *testing.T) {
	clearSessionForTest()
	req := httptest.NewRequest(http.MethodGet, "/networks", nil)
	rec := httptest.NewRecorder()
	listNetworksHandler(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	var body ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "session required", body.Message)
	assert.Equal(t, ErrCodeSessionRequired, body.Code)
}

func TestSyncHandler(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "sync-token")

	synced := false
	SetHandlers(HandlerDeps{
		Sync: func(token string) error {
			assert.Equal(t, "sync-token", token)
			synced = true
			return nil
		},
	})

	req := httptest.NewRequest(http.MethodPost, "/sync", nil)
	rec := httptest.NewRecorder()
	syncHandler(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, synced)
}

func TestCancelJoinHandler(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")

	cancelled := false
	SetHandlers(HandlerDeps{
		CancelJoin: func(network, server, token string) error {
			assert.Equal(t, "auto-join", network)
			assert.Equal(t, "api.example.com", server)
			assert.Equal(t, "token-123", token)
			cancelled = true
			return nil
		},
	})

	req := httptest.NewRequest(http.MethodDelete, "/networks/auto-join/cancel", nil)
	req.SetPathValue("network", "auto-join")
	rec := httptest.NewRecorder()
	cancelJoinHandler(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, cancelled)
}

func TestListExitNodesHandler(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")

	SetHandlers(HandlerDeps{
		ListExitNodes: func(network, server, token string) ([]models.DeviceExitNode, error) {
			assert.Equal(t, "net1", network)
			assert.Equal(t, "api.example.com", server)
			assert.Equal(t, "token-123", token)
			return []models.DeviceExitNode{{EgressID: "e1", Name: "exit-us", Selected: true}}, nil
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/networks/net1/exit_nodes", nil)
	req.SetPathValue("network", "net1")
	rec := httptest.NewRecorder()
	listExitNodesHandler(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var nodes []models.DeviceExitNode
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &nodes))
	require.Len(t, nodes, 1)
	assert.Equal(t, "e1", nodes[0].EgressID)
	assert.True(t, nodes[0].Selected)
}

func TestSelectExitNodeHandler(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")

	selected := false
	SetHandlers(HandlerDeps{
		SelectExitNode: func(network, server, token, egressID string) (*models.DeviceExitNode, error) {
			assert.Equal(t, "net1", network)
			assert.Equal(t, "e1", egressID)
			selected = true
			return &models.DeviceExitNode{EgressID: "e1", Name: "exit-us", Selected: true}, nil
		},
	})

	req := httptest.NewRequest(http.MethodPut, "/networks/net1/exit_node", strings.NewReader(`{"egress_id":"e1"}`))
	req.SetPathValue("network", "net1")
	rec := httptest.NewRecorder()
	selectExitNodeHandler(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, selected)
	var node models.DeviceExitNode
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &node))
	assert.Equal(t, "e1", node.EgressID)
}

func TestSelectExitNodeHandlerAuto(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")

	auto := false
	SetHandlers(HandlerDeps{
		SelectNearestExitNode: func(network, server, token string) (*models.DeviceExitNode, error) {
			assert.Equal(t, "net1", network)
			assert.Equal(t, "token-123", token)
			auto = true
			return &models.DeviceExitNode{EgressID: "e-near", Name: "nearest", Selected: true, Nearest: true}, nil
		},
		SelectExitNode: func(network, server, token, egressID string) (*models.DeviceExitNode, error) {
			t.Fatal("manual select should not be called when auto=true")
			return nil, nil
		},
	})

	req := httptest.NewRequest(http.MethodPut, "/networks/net1/exit_node", strings.NewReader(`{"auto":true}`))
	req.SetPathValue("network", "net1")
	rec := httptest.NewRecorder()
	selectExitNodeHandler(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, auto)
	var node models.DeviceExitNode
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &node))
	assert.Equal(t, "e-near", node.EgressID)
}

func TestSelectExitNodeHandlerEnforcedAuto(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")

	auto := false
	SetHandlers(HandlerDeps{
		NetworkRequiresAutoExit: func(network, server, token string) (bool, error) {
			assert.Equal(t, "net1", network)
			return true, nil
		},
		SelectNearestExitNode: func(network, server, token string) (*models.DeviceExitNode, error) {
			auto = true
			return &models.DeviceExitNode{EgressID: "e-near", Name: "nearest", Selected: true}, nil
		},
		SelectExitNode: func(network, server, token, egressID string) (*models.DeviceExitNode, error) {
			t.Fatal("clear must not opt out when auto exit is required")
			return nil, nil
		},
	})

	req := httptest.NewRequest(http.MethodPut, "/networks/net1/exit_node", strings.NewReader(`{"egress_id":""}`))
	req.SetPathValue("network", "net1")
	rec := httptest.NewRecorder()
	selectExitNodeHandler(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, auto)
	var node models.DeviceExitNode
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &node))
	assert.Equal(t, "e-near", node.EgressID)
}

func TestSelectExitNodeHandlerPolicyCheckFailsClosed(t *testing.T) {
	setStatus(Idle)
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")

	SetHandlers(HandlerDeps{
		NetworkRequiresAutoExit: func(network, server, token string) (bool, error) {
			return false, errors.New("server unreachable")
		},
		SelectExitNode: func(network, server, token, egressID string) (*models.DeviceExitNode, error) {
			t.Fatal("manual select must not run when policy check fails")
			return nil, nil
		},
		SelectNearestExitNode: func(network, server, token string) (*models.DeviceExitNode, error) {
			t.Fatal("auto select must not run when policy check fails")
			return nil, nil
		},
	})

	req := httptest.NewRequest(http.MethodPut, "/networks/net1/exit_node", strings.NewReader(`{"egress_id":"e1"}`))
	req.SetPathValue("network", "net1")
	rec := httptest.NewRecorder()
	selectExitNodeHandler(rec, req)

	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestSelectExitNodeHandlerRequiresSession(t *testing.T) {
	clearSessionForTest()
	req := httptest.NewRequest(http.MethodPut, "/networks/net1/exit_node", strings.NewReader(`{"egress_id":"e1"}`))
	req.SetPathValue("network", "net1")
	rec := httptest.NewRecorder()
	selectExitNodeHandler(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestClearSessionKeepsTokenOnQuit(t *testing.T) {
	SetConfigPathForTest(t.TempDir())
	t.Cleanup(func() { SetConfigPathForTest("") })

	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "keep-me")
	setStatus(Running)
	host := config.Netclient()
	require.NotNil(t, host)
	prevTenant := host.TenantID
	host.TenantID = "tenant-prev-user"
	config.UpdateNetclient(*host)
	t.Cleanup(func() {
		h := config.Netclient()
		h.TenantID = prevTenant
		config.UpdateNetclient(*h)
	})

	require.NoError(t, clearSession(false))
	assert.Equal(t, Idle, getStatus())
	assert.True(t, isSessionActive(), "quit must keep JWT for auto-login")
	_, user, token := sessionToken()
	assert.Equal(t, "alice", user)
	assert.Equal(t, "keep-me", token)
	assert.Equal(t, "tenant-prev-user", config.Netclient().TenantID,
		"disconnect-only clear must keep tenant stamp for same-session restore")

	require.NoError(t, clearSession(true))
	assert.False(t, isSessionActive(), "logout must wipe JWT")
	_, user, token = sessionToken()
	assert.Empty(t, user)
	assert.Empty(t, token)
	assert.Empty(t, config.Netclient().TenantID, "logout must clear stale tenant stamp")
}

func TestForceLogoutClearsTokenAndKeepsServer(t *testing.T) {
	SetConfigPathForTest(t.TempDir())
	t.Cleanup(func() { SetConfigPathForTest("") })

	clearSessionForTest()
	prevDeps := deps
	t.Cleanup(func() { deps = prevDeps })
	deps.ReleaseSession = func(clearServer bool, unregisterHost bool) error {
		assert.False(t, clearServer, "host delete must keep CurrServer for re-login")
		assert.False(t, unregisterHost, "remote host delete already removed enrollment")
		return nil
	}

	setupTestSession("example.com", "alice", "wipe-me")
	config.CurrServer = "example.com"
	setStatus(Running)

	ForceLogout()
	assert.Equal(t, Idle, getStatus())
	assert.False(t, isSessionActive())
	_, user, token := sessionToken()
	assert.Empty(t, user)
	assert.Empty(t, token)
	assert.Equal(t, "example.com", config.CurrServer)
}

func setupTestSession(server, username, token string) {
	config.CurrServer = server
	session.mu.Lock()
	session.username = username
	session.authToken = token
	session.tenantID = ""
	session.expiresAt = time.Time{}
	session.mu.Unlock()
}

func clearSessionForTest() {
	config.CurrServer = ""
	session.mu.Lock()
	session.username = ""
	session.authToken = ""
	session.tenantID = ""
	session.serverConfig = nmConfig.ServerConfig{}
	session.expiresAt = time.Time{}
	session.status = Idle
	session.mu.Unlock()
}

func TestGetStatusReportsIdleWhenSessionExpired(t *testing.T) {
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "expired-token")
	setStatus(Running)
	session.mu.Lock()
	session.expiresAt = time.Now().Add(-time.Minute)
	session.mu.Unlock()
	assert.Equal(t, Idle, getStatus())
}

func TestConfigureSessionRestoresDesiredConnections(t *testing.T) {
	clearSessionForTest()
	config.CurrServer = "api.example.com"
	stubCompatibleServerConfig(t, "v1.8.0")
	// CI cannot write the production desired_connections path (/etc/netclient).
	tmp := t.TempDir()
	config.SetDesiredConnectionsDirForTest(tmp)
	t.Cleanup(func() { config.SetDesiredConnectionsDirForTest("") })
	require.NoError(t, config.SetDesiredNetworks("alice", "tenant-a", []string{"net-a"}))

	restoredUser := ""
	restoredTenant := ""
	started := make(chan struct{})
	unblock := make(chan struct{})
	SetHandlers(HandlerDeps{
		RegisterSession: func(server, username, authToken, password, tenantID string) error {
			return nil
		},
		RestoreDesiredConnections: func(username, tenantID string) error {
			restoredUser = username
			restoredTenant = tenantID
			close(started)
			<-unblock
			return nil
		},
	})

	body := `{"username":"alice","auth_token":"tok","tenant_id":"tenant-a"}`
	req := httptest.NewRequest(http.MethodPut, "/session", strings.NewReader(body))
	rec := httptest.NewRecorder()
	configureSession(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	// PUT returns while restore is still in flight.
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("restore did not start")
	}
	assert.Equal(t, Restoring, getStatus())
	close(unblock)
	assert.Eventually(t, func() bool {
		return restoredUser == "alice" && restoredTenant == "tenant-a" && getStatus() == Running
	}, time.Second, 10*time.Millisecond)
}

func TestConfigureSessionSkipsRestoreWhenDesiredEmpty(t *testing.T) {
	// SaaS Switch Tenant clears desired; PUT /session must not hold Restoring
	// for the daemon reset when there is nothing to reconnect.
	clearSessionForTest()
	config.CurrServer = "api.example.com"
	stubCompatibleServerConfig(t, "v1.8.0")
	tmp := t.TempDir()
	config.SetDesiredConnectionsDirForTest(tmp)
	t.Cleanup(func() { config.SetDesiredConnectionsDirForTest("") })

	restoreCalled := false
	endReleaseCalled := false
	SetHandlers(HandlerDeps{
		RegisterSession: func(server, username, authToken, password, tenantID string) error {
			return nil
		},
		RestoreDesiredConnections: func(username, tenantID string) error {
			restoreCalled = true
			return nil
		},
		EndSessionRelease: func() {
			endReleaseCalled = true
		},
	})

	body := `{"username":"alice","auth_token":"tok","tenant_id":"tenant-b"}`
	req := httptest.NewRequest(http.MethodPut, "/session", strings.NewReader(body))
	rec := httptest.NewRecorder()
	configureSession(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, Running, getStatus(),
		"empty desired must skip Restoring so Switch Tenant is not blocked on daemon reset")
	assert.False(t, restoreCalled, "noop restore path must not invoke restoreDesiredConnections")
	assert.True(t, endReleaseCalled,
		"skip-restore must still clear sessionReleased so Connect survives peer sync")
}

func TestIsSessionHandoff(t *testing.T) {
	assert.False(t, isSessionHandoff("", "", "alice", ""))
	assert.False(t, isSessionHandoff("alice", "tenant-a", "alice", "tenant-a"))
	assert.False(t, isSessionHandoff("alice", "tenant-a", "alice", ""),
		"same user omitting tenant_id is wake/re-auth, not handoff")
	assert.False(t, isSessionHandoff("alice", "", "alice", "tenant-a"),
		"same user filling tenant_id is not handoff")
	assert.True(t, isSessionHandoff("alice", "", "bob", ""))
	assert.True(t, isSessionHandoff("alice", "tenant-a", "alice", "tenant-b"))
}

func TestConfigureSessionHandoffDisconnectsPriorUser(t *testing.T) {
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "alice-token")
	stubCompatibleServerConfig(t, "v1.8.0")

	released := false
	registeredUser := ""
	SetHandlers(HandlerDeps{
		ReleaseSession: func(clearServer bool, unregisterHost bool) error {
			released = true
			assert.False(t, clearServer)
			assert.True(t, unregisterHost)
			return nil
		},
		RegisterSession: func(server, username, authToken, password, tenantID string) error {
			registeredUser = username
			assert.Equal(t, "api.example.com", server)
			assert.Equal(t, "bob-token", authToken)
			return nil
		},
	})

	body := `{"username":"bob","auth_token":"bob-token"}`
	req := httptest.NewRequest(http.MethodPut, "/session", strings.NewReader(body))
	rec := httptest.NewRecorder()
	configureSession(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, released, "expected prior user networks to be disconnected before handoff")
	assert.Equal(t, "bob", registeredUser)
}

func TestConfigureSessionHandoffOnTenantChange(t *testing.T) {
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "alice-token")
	stubCompatibleServerConfig(t, "v1.8.0")
	session.mu.Lock()
	session.tenantID = "tenant-a"
	session.mu.Unlock()

	released := false
	gotTenant := ""
	SetHandlers(HandlerDeps{
		ReleaseSession: func(clearServer bool, unregisterHost bool) error {
			released = true
			assert.True(t, unregisterHost)
			return nil
		},
		RegisterSession: func(server, username, authToken, password, tenantID string) error {
			gotTenant = tenantID
			return nil
		},
	})

	body := `{"username":"alice","auth_token":"alice-token","tenant_id":"tenant-b"}`
	req := httptest.NewRequest(http.MethodPut, "/session", strings.NewReader(body))
	rec := httptest.NewRecorder()
	configureSession(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, released, "expected disconnect when tenant changes")
	assert.Equal(t, "tenant-b", gotTenant)
	assert.Equal(t, "tenant-b", sessionTenantID())
}

func TestConfigureSessionSameUserOmitsTenantDoesNotUnregister(t *testing.T) {
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "alice-token")
	stubCompatibleServerConfig(t, "v1.8.0")
	session.mu.Lock()
	session.tenantID = "tenant-a"
	session.mu.Unlock()

	released := false
	gotTenant := ""
	SetHandlers(HandlerDeps{
		ReleaseSession: func(clearServer bool, unregisterHost bool) error {
			released = true
			return nil
		},
		RegisterSession: func(server, username, authToken, password, tenantID string) error {
			gotTenant = tenantID
			return nil
		},
	})

	// Wake / token refresh often re-PUTs without tenant_id.
	body := `{"username":"alice","auth_token":"alice-token-refreshed"}`
	req := httptest.NewRequest(http.MethodPut, "/session", strings.NewReader(body))
	rec := httptest.NewRecorder()
	configureSession(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.False(t, released, "same-user re-auth must not DELETE the host")
	assert.Equal(t, "tenant-a", gotTenant, "omitted tenant_id should keep prior session tenant")
	assert.Equal(t, "tenant-a", sessionTenantID())
}

func TestConfigureSessionHandoffSkippedWhenConfigFetchFails(t *testing.T) {
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "alice-token")
	session.mu.Lock()
	session.tenantID = "tenant-a"
	session.mu.Unlock()

	prev := fetchServerConfig
	t.Cleanup(func() { fetchServerConfig = prev })
	fetchServerConfig = func(ctx context.Context, server, username, authToken, tenantID string) (nmConfig.ServerConfig, error) {
		return nmConfig.ServerConfig{}, errors.New("failed to fetch server config: 400 Bad Request")
	}

	released := false
	SetHandlers(HandlerDeps{
		ReleaseSession: func(clearServer bool, unregisterHost bool) error {
			released = true
			return nil
		},
		RegisterSession: func(server, username, authToken, password, tenantID string) error {
			t.Fatal("register must not run when config fetch fails")
			return nil
		},
	})

	body := `{"username":"bob","auth_token":"bob-token","tenant_id":"tenant-b"}`
	req := httptest.NewRequest(http.MethodPut, "/session", strings.NewReader(body))
	rec := httptest.NewRecorder()
	configureSession(rec, req)

	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.False(t, released, "failed compatibility check must not unregister the prior host")
	assert.Equal(t, "alice", session.username)
	assert.Equal(t, "tenant-a", sessionTenantID())
}

func TestGetServerIncludesTenantID(t *testing.T) {
	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token-123")
	session.mu.Lock()
	session.tenantID = "tenant-xyz"
	session.status = Running
	session.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/server", nil)
	rec := httptest.NewRecorder()
	getServer(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var resp GetServerResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "tenant-xyz", resp.TenantID)
	assert.Equal(t, "alice", resp.Username)
}

func TestGetServerIncludesDesiredNetworks(t *testing.T) {
	clearSessionForTest()
	tmp := t.TempDir()
	config.SetDesiredConnectionsDirForTest(tmp)
	t.Cleanup(func() { config.SetDesiredConnectionsDirForTest("") })

	require.NoError(t, config.SetDesiredNetworks("alice", "tenant-xyz", []string{"net-b", "net-a"}))

	setupTestSession("api.example.com", "alice", "token-123")
	session.mu.Lock()
	session.tenantID = "tenant-xyz"
	session.status = Restoring
	session.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/server", nil)
	rec := httptest.NewRecorder()
	getServer(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var resp GetServerResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, []string{"net-b", "net-a"}, resp.DesiredNetworks)
}
