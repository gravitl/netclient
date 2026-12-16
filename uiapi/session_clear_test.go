package uiapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blockUserSessionFile makes os.Remove(userSessionPath()) fail by turning the
// path into a non-empty directory.
func blockUserSessionFile(t *testing.T) string {
	t.Helper()
	path := userSessionPath()
	require.NoError(t, os.MkdirAll(filepath.Join(path, "child"), 0o775))
	return path
}

func TestClearSessionLogoutMissingFilesIsNotAnError(t *testing.T) {
	SetConfigPathForTest(t.TempDir())
	t.Cleanup(func() { SetConfigPathForTest("") })

	clearSessionForTest()
	require.NoError(t, clearSession(true))
	// Quit with nothing persisted must not fail either.
	require.NoError(t, clearSession(false))
}

func TestClearSessionLogoutRemovesLegacyUISession(t *testing.T) {
	SetConfigPathForTest(t.TempDir())
	prevLegacy := legacyPathForTest
	SetLegacyConfigPathForTest(t.TempDir())
	t.Cleanup(func() {
		SetConfigPathForTest("")
		SetLegacyConfigPathForTest(prevLegacy)
	})

	clearSessionForTest()
	legacy := legacyUISessionPath()
	require.NoError(t, os.WriteFile(legacy, []byte(`{"username":"alice","auth_token":"token"}`), 0o600))

	// Sanity: without cleanup the legacy file is re-imported.
	migrateLegacyConfig()
	_, err := os.Stat(userSessionPath())
	require.NoError(t, err)

	require.NoError(t, clearSession(true))
	_, err = os.Stat(legacy)
	assert.True(t, os.IsNotExist(err), "legacy .uisession.json must be removed on logout")

	// Next load must not resurrect the session.
	migrateLegacyConfig()
	_, err = os.Stat(userSessionPath())
	assert.True(t, os.IsNotExist(err), "legacy session must not be re-migrated after logout")
}

func TestPersistMigratedLegacySessionKeepsCtxWhenSaveFails(t *testing.T) {
	SetConfigPathForTest(t.TempDir())
	prevLegacy := legacyPathForTest
	SetLegacyConfigPathForTest(t.TempDir())
	t.Cleanup(func() {
		SetConfigPathForTest("")
		SetLegacyConfigPathForTest(prevLegacy)
	})

	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token")
	ctx := legacySessionPath()
	require.NoError(t, os.WriteFile(ctx, []byte(`{"username":"alice","auth_token":"token"}`), 0o600))

	// A directory at the destination makes the save fail.
	require.NoError(t, os.MkdirAll(userSessionPath(), 0o775))
	persistMigratedLegacySession()
	_, err := os.Stat(ctx)
	assert.NoError(t, err, "ctx.json is the only copy and must survive a failed save")

	// Once the save works, the legacy file is dropped.
	require.NoError(t, os.RemoveAll(userSessionPath()))
	persistMigratedLegacySession()
	_, err = os.Stat(userSessionPath())
	assert.NoError(t, err)
	_, err = os.Stat(ctx)
	assert.True(t, os.IsNotExist(err), "ctx.json must be removed after a successful save")
}

func TestClearSessionLogoutReportsRemoveFailure(t *testing.T) {
	SetConfigPathForTest(t.TempDir())
	t.Cleanup(func() { SetConfigPathForTest("") })

	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token")
	path := blockUserSessionFile(t)

	err := clearSession(true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
	// In-memory credentials are wiped even though the file survived.
	assert.False(t, isSessionActive())
}

func TestReleaseSessionHandlerFailsWhenSessionFileSurvives(t *testing.T) {
	SetConfigPathForTest(t.TempDir())
	t.Cleanup(func() { SetConfigPathForTest("") })

	clearSessionForTest()
	setupTestSession("api.example.com", "alice", "token")
	blockUserSessionFile(t)

	req := httptest.NewRequest(http.MethodDelete, "/session?clear_token=true", nil)
	rec := httptest.NewRecorder()
	releaseSession(rec, req)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, Idle, getStatus())

	// Without a failure the same handler still reports success.
	require.NoError(t, os.RemoveAll(userSessionPath()))
	rec = httptest.NewRecorder()
	releaseSession(rec, httptest.NewRequest(http.MethodDelete, "/session?clear_token=true", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestReleaseSessionDemoteServerClearsEnrollment(t *testing.T) {
	dir := t.TempDir()
	SetConfigPathForTest(dir)
	t.Cleanup(func() {
		SetConfigPathForTest("")
		config.Servers = make(map[string]config.Server)
		config.CurrServer = ""
	})

	clearSessionForTest()
	setupTestSession("tenant.example.com", "alice", "token")
	SetHandlers(HandlerDeps{
		ReleaseSession: func(clearServer bool, unregisterHost bool) error { return nil },
	})
	t.Cleanup(func() { SetHandlers(HandlerDeps{}) })

	config.Servers = map[string]config.Server{
		"tenant.example.com": {
			Name: "tenant.example.com",
			ServerConfig: models.ServerConfig{
				Server:   "tenant.example.com",
				API:      "api.tenant.example.com:443",
				APIHost:  "api.tenant.example.com",
				TenantID: "tenant-a",
			},
		},
	}
	config.CurrServer = "tenant.example.com"
	require.True(t, config.IsRegisteredToServer("tenant.example.com"))

	rec := httptest.NewRecorder()
	releaseSession(rec, httptest.NewRequest(
		http.MethodDelete,
		"/session?clear_token=true&demote_server=true",
		nil,
	))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.False(t, config.IsRegisteredToServer("tenant.example.com"),
		"SaaS soft switch must demote CurrServer so the next login re-registers")
	srv := config.GetServer("tenant.example.com")
	require.NotNil(t, srv)
	assert.Equal(t, "api.tenant.example.com:443", srv.API)
	assert.Empty(t, srv.Server)
	assert.Empty(t, srv.TenantID)
}

func TestAdoptPreviouslyEnrolledDestinationDemotesForReregister(t *testing.T) {
	// SaaS Switch Tenant: soft-clear demotes the source, then POST /server adopts
	// a destination that was enrolled on an earlier visit. UpsertPartialServer
	// preserves Server/TenantID; without the demote that configureServer now
	// runs when enrolledBefore, PUT /session skips register and pull 401s.
	t.Cleanup(func() {
		config.Servers = make(map[string]config.Server)
		config.CurrServer = ""
	})

	dest := "efa4b403-e92c-4309-9678-bf7ca43be5a8.app.staging.netmaker.io"
	api := "api-efa4b403-e92c-4309-9678-bf7ca43be5a8.app.staging.netmaker.io:443"
	config.Servers = map[string]config.Server{
		dest: {
			Name: dest,
			ServerConfig: models.ServerConfig{
				Server:   dest,
				API:      api,
				APIHost:  "api-efa4b403-e92c-4309-9678-bf7ca43be5a8.app.staging.netmaker.io",
				TenantID: "efa4b403-e92c-4309-9678-bf7ca43be5a8",
			},
		},
	}
	require.True(t, config.IsRegisteredToServer(dest))

	// Same steps configureServer takes after setting CurrServer.
	// Disk write may fail outside the install dir; in-memory map is updated first.
	_ = config.UpsertPartialServer(dest, api)
	require.True(t, config.IsRegisteredToServer(dest),
		"UpsertPartialServer must keep prior enrollment (bug precondition)")
	config.CurrServer = dest
	demoteCurrServerEnrollment()

	assert.False(t, config.IsRegisteredToServer(dest),
		"adopting a previously enrolled SaaS tenant must demote enrollment for re-register")
	srv := config.GetServer(dest)
	require.NotNil(t, srv)
	assert.Equal(t, api, srv.API)
	assert.Empty(t, srv.Server)
	assert.Empty(t, srv.TenantID)
}
