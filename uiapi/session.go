package uiapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/gravitl/netclient/config"
	nmConfig "github.com/gravitl/netmaker/config"
)

// sessionRestoreGen invalidates in-flight restore goroutines when a newer
// session is configured (or the session is released).
var sessionRestoreGen atomic.Uint64

// sessionRestoreAbort is set on logout/handoff so restoreDesiredConnections
// can stop between steps even while the HTTP session is still active.
var sessionRestoreAbort atomic.Bool

// sessionHasRestoreWork reports whether PUT /session should hold status=restoring
// to reconnect prior networks/exit. Empty desired (common after SaaS Switch Tenant
// clears state) must not block the GUI on the daemon in-process reset.
func sessionHasRestoreWork(username, tenantID string) bool {
	if len(config.GetDesiredNetworks(username, tenantID)) > 0 {
		return true
	}
	if config.GetDesiredWantIGW(username, tenantID) || config.GetDesiredAutoExit(username, tenantID) {
		return true
	}
	return strings.TrimSpace(config.GetDesiredEgressID(username, tenantID)) != ""
}

// beginSessionRestore marks a new async restore generation and returns its id.
func beginSessionRestore() uint64 {
	sessionRestoreAbort.Store(false)
	SetRestorePhase(RestorePhaseNetworks)
	return sessionRestoreGen.Add(1)
}

// finishSessionRestore sets Running only if this restore generation is still
// current and the session is still in Restoring.
func finishSessionRestore(gen uint64) {
	if sessionRestoreGen.Load() != gen {
		slog.Debug("uiapi session restore finished but generation stale; leaving status unchanged")
		return
	}
	SetRestorePhase("")
	if getStatus() == Restoring {
		slog.Debug("uiapi session restore complete")
		setStatus(Running)
	}
}

// cancelSessionRestore invalidates any in-flight restore (logout / handoff).
func cancelSessionRestore() {
	sessionRestoreAbort.Store(true)
	sessionRestoreGen.Add(1)
	SetRestorePhase("")
	slog.Debug("uiapi session restore cancelled")
}

// Restore phase values exposed on GET /server while status=restoring.
const (
	RestorePhaseRegister = "register"
	RestorePhaseNetworks = "networks"
	RestorePhaseExit     = "exit"
	RestorePhaseRoutes   = "routes"
)

var (
	restorePhaseMu        sync.Mutex
	sessionRestorePhase   string
	restorePhaseStartedNS int64 // UnixNano when Networks/Exit/Routes began; 0 when idle
)

// OnRestoreIdle is set by the desktop package. Invoked when the restore phase
// transitions from a non-empty value to idle so deferred exit reconcile/teardown
// can run after the hold window.
var OnRestoreIdle func()

func restorePhaseHoldsIGW(phase string) bool {
	switch phase {
	case RestorePhaseNetworks, RestorePhaseExit, RestorePhaseRoutes:
		return true
	default:
		return false
	}
}

// SetRestorePhase records what session restore is doing for the GUI.
func SetRestorePhase(phase string) {
	restorePhaseMu.Lock()
	prev := sessionRestorePhase
	if restorePhaseHoldsIGW(phase) {
		// Refresh the clock only when entering a hold phase from outside one
		// (Networks→Exit→Routes keep the original start).
		if !restorePhaseHoldsIGW(prev) {
			restorePhaseStartedNS = time.Now().UnixNano()
		}
	} else {
		restorePhaseStartedNS = 0
	}
	sessionRestorePhase = phase
	fireIdle := prev != "" && phase == "" && OnRestoreIdle != nil
	idle := OnRestoreIdle
	restorePhaseMu.Unlock()
	// Callback outside the lock — desktop may re-enter restore helpers.
	if fireIdle {
		idle()
	}
}

// GetRestorePhase returns the current restore phase, or empty when idle.
func GetRestorePhase() string {
	restorePhaseMu.Lock()
	defer restorePhaseMu.Unlock()
	return sessionRestorePhase
}

// RestorePhaseStartedAt returns when the current Networks/Exit/Routes hold began.
// Zero means idle or Register-only.
func RestorePhaseStartedAt() time.Time {
	restorePhaseMu.Lock()
	ns := restorePhaseStartedNS
	restorePhaseMu.Unlock()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// ForceRestorePhaseStartedAtForTest overrides the restore hold clock in tests.
func ForceRestorePhaseStartedAtForTest(t time.Time) {
	restorePhaseMu.Lock()
	defer restorePhaseMu.Unlock()
	if t.IsZero() {
		restorePhaseStartedNS = 0
		return
	}
	restorePhaseStartedNS = t.UnixNano()
}

// SessionAuthToken returns the active desktop session JWT, or empty if none.
func SessionAuthToken() string {
	_, _, token := sessionToken()
	return token
}

// ShouldAbortSessionRestore is true when logout/handoff cancelled restore or
// the session is no longer usable.
func ShouldAbortSessionRestore() bool {
	if sessionRestoreAbort.Load() {
		return true
	}
	st := getStatus()
	return st == Closing || st == Idle
}

type persistedUserSession struct {
	// PendingServer is read only for one-time migration from older session files.
	PendingServer string                `json:"pending_server,omitempty"`
	Username      string                `json:"username"`
	AuthToken     string                `json:"auth_token"`
	TenantID      string                `json:"tenant_id"`
	ServerConfig  nmConfig.ServerConfig `json:"server_config"`
	Notice        SessionNotice         `json:"notice,omitempty"`
}

type sessionState struct {
	mu           sync.RWMutex
	status       Status
	username     string
	authToken    string
	tenantID     string
	serverConfig nmConfig.ServerConfig
	expiresAt    time.Time
	notice       SessionNotice
}

var session sessionState

func userSessionPath() string {
	return filepath.Join(GetConfigPath(), ".uisession.json")
}

func legacySessionPath() string {
	return filepath.Join(legacyDesktopConfigPath(), "ctx.json")
}

type legacyDaemonContext struct {
	Server    string `json:"server"`
	Username  string `json:"username"`
	AuthToken string `json:"auth_token"`
}

func loadSession() {
	migrateLegacyConfig()
	config.SetServerCtx()

	if stored, ok := readPersistedUserSession(userSessionPath()); ok {
		migrateLegacyServer(stored.PendingServer)
		applyPersistedUserSession(stored)
		rewriteUserSessionIfLegacy(stored)
		return
	}
	if stored, ok := loadLegacyUserSession(); ok {
		migrateLegacyServer(stored.PendingServer)
		applyPersistedUserSession(stored)
		persistMigratedLegacySession()
		return
	}
}

// persistMigratedLegacySession saves the in-memory session to .uisession.json
// and then drops the legacy ctx.json so a later logout (which deletes
// .uisession.json) cannot resurrect the stale session. ctx.json is removed only
// after the save succeeds; otherwise it is the sole copy and the migration is
// retried on the next load.
func persistMigratedLegacySession() {
	if err := saveUserSession(); err != nil {
		slog.Warn("uiapi legacy session migration failed; keeping ctx.json", "error", err)
		return
	}
	if err := os.Remove(legacySessionPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("uiapi could not remove migrated legacy ctx.json", "error", err)
	}
}

func readPersistedUserSession(path string) (persistedUserSession, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return persistedUserSession{}, false
	}
	var stored persistedUserSession
	if err := json.Unmarshal(data, &stored); err != nil {
		return persistedUserSession{}, false
	}
	if stored.Username == "" && stored.AuthToken == "" && stored.PendingServer == "" {
		return persistedUserSession{}, false
	}
	return stored, true
}

func loadLegacyUserSession() (persistedUserSession, bool) {
	data, err := os.ReadFile(legacySessionPath())
	if err != nil {
		return persistedUserSession{}, false
	}
	var legacy legacyDaemonContext
	if err := json.Unmarshal(data, &legacy); err != nil {
		return persistedUserSession{}, false
	}
	if legacy.Server == "" && legacy.Username == "" && legacy.AuthToken == "" {
		return persistedUserSession{}, false
	}
	return persistedUserSession{
		PendingServer: legacy.Server,
		Username:      legacy.Username,
		AuthToken:     legacy.AuthToken,
	}, true
}

func migrateLegacyServer(server string) {
	server = normalizeServerHost(server)
	if server == "" || getCurrServerName() != "" {
		return
	}
	if key := config.ResolveServerKey(server); key != "" {
		server = key
	}
	config.CurrServer = server
	_ = config.SetCurrServerCtxInFile(server)
}

func rewriteUserSessionIfLegacy(stored persistedUserSession) {
	if stored.PendingServer == "" {
		return
	}
	_ = saveUserSession()
}

func applyPersistedUserSession(stored persistedUserSession) {
	session.mu.Lock()
	defer session.mu.Unlock()
	session.username = stored.Username
	session.authToken = stored.AuthToken
	session.tenantID = stored.TenantID
	session.serverConfig = stored.ServerConfig
	if session.authToken != "" {
		exp, expired := tokenExpiry(session.authToken)
		if !expired {
			session.expiresAt = exp
			session.status = Running
		} else if !exp.IsZero() {
			session.expiresAt = exp
			session.status = Idle
		}
	}
	session.notice = stored.Notice
}

func saveUserSession() error {
	session.mu.RLock()
	stored := persistedUserSession{
		Username:     session.username,
		AuthToken:    session.authToken,
		TenantID:     session.tenantID,
		ServerConfig: session.serverConfig,
		Notice:       session.notice,
	}
	session.mu.RUnlock()
	if stored.Username == "" && stored.AuthToken == "" {
		// Nothing to persist; a missing file is already the desired state.
		if err := os.Remove(userSessionPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	if err := ensureConfigDir(); err != nil {
		return err
	}
	return os.WriteFile(userSessionPath(), data, 0600)
}

// removeSessionFiles deletes the persisted session and the legacy session files
// (ctx.json and .uisession.json), which migrateLegacyConfig/loadSession would
// otherwise re-import on next load. Missing files are not an error.
func removeSessionFiles() error {
	var errs []error
	for _, path := range []string{legacySessionPath(), legacyUISessionPath(), userSessionPath()} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %s: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

func clearSession(clearToken bool) error {
	session.mu.Lock()
	session.status = Idle
	if clearToken {
		// Explicit logout: wipe credentials so reopen does not auto-login.
		session.username = ""
		session.authToken = ""
		session.tenantID = ""
		session.serverConfig = nmConfig.ServerConfig{}
		session.expiresAt = time.Time{}
	}
	session.notice = SessionNotice{}
	session.mu.Unlock()
	if clearToken {
		// UI logout must not leave a stale host tenant stamp from the previous
		// user/session; desktop register/device headers read Netclient.TenantID.
		clearLocalHostTenantStamp()
		return removeSessionFiles()
	}
	// App quit / disconnect-only: keep JWT so Desktop can restore the session.
	return saveUserSession()
}

func clearLocalHostTenantStamp() {
	config.ClearNetclientTenantID()
}

// EnsureSessionLoaded reads the persisted desktop session into memory.
// The CLI is a separate process from the daemon and otherwise sees no login.
func EnsureSessionLoaded() {
	loadSession()
}

// IsSessionActive reports whether a non-expired desktop UI session is loaded.
func IsSessionActive() bool {
	return isSessionActive()
}

// SessionIdentity returns the logged-in username and tenant for auto-reconnect.
func SessionIdentity() (username, tenantID string) {
	session.mu.RLock()
	defer session.mu.RUnlock()
	return session.username, session.tenantID
}

// RestrictToSingleNetwork reports the RAC setting from the persisted session.
func RestrictToSingleNetwork() bool {
	return racRestrictToSingleNetwork()
}

func isSessionActive() bool {
	session.mu.RLock()
	defer session.mu.RUnlock()
	if session.username == "" || session.authToken == "" {
		return false
	}
	if !session.expiresAt.IsZero() && session.expiresAt.Before(time.Now()) {
		return false
	}
	return true
}

func getStatus() Status {
	session.mu.RLock()
	defer session.mu.RUnlock()
	if session.username == "" || session.authToken == "" {
		return Idle
	}
	if !session.expiresAt.IsZero() && session.expiresAt.Before(time.Now()) {
		return Idle
	}
	return session.status
}

func setStatus(status Status) {
	session.mu.Lock()
	prev := session.status
	session.status = status
	session.mu.Unlock()
	if prev != status {
		slog.Debug("uiapi session status", "from", prev, "to", status)
	}
}

// SetSessionNotice stores a GUI notice and persists it with the session so a
// daemon restart still returns it on GET /session.
func SetSessionNotice(notice SessionNotice) {
	session.mu.Lock()
	session.notice = notice
	session.mu.Unlock()
	_ = saveUserSession()
}

// ClearSessionNotice drops the current GUI notice.
func ClearSessionNotice() {
	session.mu.Lock()
	if session.notice.Code == "" {
		session.mu.Unlock()
		return
	}
	session.notice = SessionNotice{}
	session.mu.Unlock()
	_ = saveUserSession()
}

// GetSessionNotice returns the current GUI notice. Code is empty when there is none.
func GetSessionNotice() SessionNotice {
	session.mu.RLock()
	defer session.mu.RUnlock()
	return session.notice
}

func tokenExpiry(tokenString string) (time.Time, bool) {
	parser := jwt.Parser{}
	claims := &jwt.RegisteredClaims{}
	_, _, err := parser.ParseUnverified(tokenString, claims)
	if err != nil || claims.ExpiresAt == nil {
		return time.Time{}, true
	}
	return claims.ExpiresAt.Time, false
}

func setSession(username, authToken, tenantID string, serverConfig nmConfig.ServerConfig) {
	exp, _ := tokenExpiry(authToken)
	session.mu.Lock()
	session.username = username
	session.authToken = authToken
	session.tenantID = strings.TrimSpace(tenantID)
	session.serverConfig = serverConfig
	session.expiresAt = exp
	session.status = Running
	session.notice = SessionNotice{}
	session.mu.Unlock()
	_ = saveUserSession()
}

func sessionToken() (server, username, authToken string) {
	session.mu.RLock()
	username = session.username
	authToken = session.authToken
	session.mu.RUnlock()
	return activeServerAddress(), username, authToken
}

func sessionTenantID() string {
	session.mu.RLock()
	defer session.mu.RUnlock()
	return session.tenantID
}

// isSessionHandoff reports whether PUT /session is switching user or MSP tenant
// and must DELETE the prior host enrollment. Same-user re-auth (sleep/wake,
// token refresh) often omits tenant_id while the in-memory session still has
// one — that must not unregister the device.
func isSessionHandoff(prevUser, prevTenant, newUser, newTenant string) bool {
	prevUser = strings.TrimSpace(prevUser)
	newUser = strings.TrimSpace(newUser)
	prevTenant = strings.TrimSpace(prevTenant)
	newTenant = strings.TrimSpace(newTenant)
	if prevUser == "" {
		return false
	}
	if prevUser != newUser {
		return true
	}
	// Same user: only a real tenant switch when both sides name a tenant.
	if prevTenant != "" && newTenant != "" && prevTenant != newTenant {
		return true
	}
	return false
}

// SessionCredentials returns the active server and user token for device API calls.
func SessionCredentials() (server, authToken string) {
	session.mu.RLock()
	authToken = session.authToken
	session.mu.RUnlock()
	return activeServerAddress(), authToken
}

func configuredServer() string {
	return activeServerAddress()
}

func isServerSet(server string) bool {
	active := activeServerAddress()
	if active == "" {
		return false
	}
	if server == "" {
		return true
	}
	return normalizeServerHost(server) == active
}

func serverConfig() nmConfig.ServerConfig {
	session.mu.RLock()
	defer session.mu.RUnlock()
	return session.serverConfig
}

func racRestrictToSingleNetwork() bool {
	return serverConfig().RacRestrictToSingleNetwork
}

func normalizeServerHost(server string) string {
	return strings.TrimPrefix(strings.TrimSpace(server), "https://")
}
