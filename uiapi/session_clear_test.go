package uiapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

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
