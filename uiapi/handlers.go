package uiapi

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strings"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
)

func respondServerIncompatible(w http.ResponseWriter, serverVersion string) {
	msg := serverIncompatibleMessage(serverVersion)
	uiLog(0, "uiapi: server incompatible:", msg)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(ErrorResponse{
		Message: msg,
		Code:    ErrCodeServerIncompatible,
	})
}

func checkHealth(w http.ResponseWriter, r *http.Request) {
	resp := DaemonHealthStatus{
		Status:         DaemonStatusOK,
		CurrentVersion: config.Version,
		LatestVersion:  config.Version,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func configureServer(w http.ResponseWriter, r *http.Request) {
	var req SetServerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondConfigureServerError(w, "invalid request body")
		return
	}
	// Name / map key = base domain (nm...) or SaaS tenant UUID.
	// API must be a dialable host (api.<domain> / api-<tenant>.app…), never the UUID.
	domain := config.NormalizeServerHost(req.Server)
	domain = strings.TrimPrefix(domain, "api.")
	rawHost := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(req.Server), "https://"), "http://")
	if i := strings.Index(rawHost, "/"); i >= 0 {
		rawHost = rawHost[:i]
	}
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		rawHost = h
	}
	if domain == "" {
		if err := releaseSessionForServerChange("clear server"); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
			return
		}
		auth.CleanJwtToken()
		config.MarkServerContextChanged()
		config.CurrServer = ""
		if err := config.SetCurrServerCtxInFile(""); err != nil {
			uiLog(0, "uiapi: failed to clear server context:", err.Error())
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
			return
		}
		uiLog(0, "uiapi: server context cleared")
		w.WriteHeader(http.StatusOK)
		return
	}

	api := resolveConfigureServerAPI(domain, req.API, req.Server, rawHost)
	if !config.IsUsableServerAPI(api, domain) {
		if config.IsTenantServerKey(domain) {
			respondConfigureServerError(w, "api host required for tenant server")
		} else {
			respondConfigureServerError(w, "invalid server")
		}
		return
	}
	// Reject known-old servers on save when /api/server/status is reachable.
	// Unreachable servers are still saved; PUT /session re-checks with auth.
	if ver, err := fetchServerStatusVersion(r.Context(), api); err != nil {
		uiLog(1, "uiapi: could not verify server version on save:", err.Error())
	} else if !IsDesktopServerCompatible(ver) {
		respondServerIncompatible(w, ver)
		return
	}
	if key := config.ResolveServerKey(domain); key != "" {
		resolved := strings.TrimPrefix(config.NormalizeServerHost(key), "api.")
		// Only canonicalize aliases for the same logical host. Never adopt an
		// unrelated servers.json entry (e.g. sole "comms" when saving a new domain).
		if resolved == domain {
			domain = resolved
		}
	}
	if isServerSet(domain) {
		// Refresh API endpoint even when domain is already selected.
		_ = config.UpsertPartialServer(domain, api)
		w.WriteHeader(http.StatusOK)
		return
	}
	// Desktop may show Login while the daemon still has a JWT (logout/GUI desync).
	// Release that session instead of forcing a manual logout dance.
	enrolledBefore := config.IsRegisteredToServer(domain)
	var beforeServer, beforeTenant string
	if existing := config.GetServer(domain); existing != nil {
		beforeServer = strings.TrimSpace(existing.Server)
		beforeTenant = strings.TrimSpace(existing.TenantID)
	}
	uiLog(0, fmt.Sprintf(
		"uiapi: POST /server adopting %s (was_enrolled=%v server=%q tenant=%q curr=%q)",
		domain, enrolledBefore, beforeServer, beforeTenant, config.CurrServer,
	))
	if err := releaseSessionForServerChange("change server to " + domain); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	// Drop any cached host JWT from the previous server. Without an active UI
	// session ReleaseSession never runs, so Pull during the next login would
	// reuse the old token against the new API ("login fails until netclient pull").
	auth.CleanJwtToken()
	config.MarkServerContextChanged()
	config.CurrServer = domain
	if err := config.SetCurrServerCtxInFile(domain); err != nil {
		uiLog(0, "uiapi: failed to persist server context:", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	if err := config.UpsertPartialServer(domain, api); err != nil {
		uiLog(0, "uiapi: failed to persist server API:", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	// SaaS Switch Tenant demotes the *source* CurrServer on soft-clear, but the
	// destination may still be enrolled from a prior visit. UpsertPartialServer
	// preserves that enrollment, so PUT /session would skip register and pull
	// with a stale device JWT → unauthorized. Demote the destination so the
	// next session always re-registers with the fresh tenant JWT.
	if enrolledBefore {
		demoteCurrServerEnrollment()
	}
	enrolledAfter := config.IsRegisteredToServer(domain)
	var afterServer, afterTenant string
	if existing := config.GetServer(domain); existing != nil {
		afterServer = strings.TrimSpace(existing.Server)
		afterTenant = strings.TrimSpace(existing.TenantID)
	}
	uiLog(0, fmt.Sprintf(
		"uiapi: server set to %s (api %s) enrolled_after=%v server=%q tenant=%q",
		domain, api, enrolledAfter, afterServer, afterTenant,
	))
	w.WriteHeader(http.StatusOK)
}

// resolveConfigureServerAPI picks the dialable API host for POST /server.
// Explicit req.API wins; otherwise preserve a good existing entry; otherwise use
// the host the user typed (api.nm.x, apinm.x, …). Never invent api.<domain> —
// installs use custom API hostnames. Never returns a bare tenant UUID.
func resolveConfigureServerAPI(domain, reqAPI, reqServer, rawHost string) string {
	var existingAPI string
	if existing := config.GetServer(domain); existing != nil {
		existingAPI = existing.API
	}
	api := config.PreferExistingServerAPI(existingAPI, reqAPI)
	if config.IsUsableServerAPI(api, domain) {
		return api
	}
	if config.IsTenantServerKey(domain) {
		return api
	}
	typed := strings.TrimSpace(reqServer)
	if typed == "" {
		typed = rawHost
	}
	api = config.NormalizeServerAPI(typed)
	return config.PreferExistingServerAPI(existingAPI, api)
}

func respondConfigureServerError(w http.ResponseWriter, message string) {
	uiLog(0, "uiapi: POST /server rejected:", message)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(ErrorResponse{Message: message})
}

// releaseSessionForServerChange drops an active UI session so POST /server can
// proceed when the Desktop login/settings UI is out of sync with the daemon.
// Always clears desired reconnect state and local nodes/peers (even when already
// logged out): desired is keyed by username+tenant only, and nodes.json is not
// server-scoped — without this, SaaS→on-prem (or any CurrServer change) restores
// foreign networks in the GUI.
func releaseSessionForServerChange(reason string) error {
	defer func() {
		clearLocalNetworkStateForServerChange(reason)
		if err := config.ClearAllDesiredConnections(); err != nil {
			uiLog(1, "uiapi: failed to clear desired connections before", reason+":", err.Error())
		} else {
			uiLog(0, "uiapi: cleared desired connections before", reason)
		}
	}()
	if !isSessionActive() {
		return nil
	}
	uiLog(0, "uiapi: releasing session before", reason)
	setStatus(Closing)
	if err := releaseSessionFn(false, true); err != nil {
		uiLog(1, "uiapi: error releasing session before server change:", err.Error())
	}
	// Changing server must drop the JWT; keep-token (false) is only for app quit.
	if err := clearSession(true); err != nil {
		uiLog(0, "uiapi: error clearing session before server change:", err.Error())
		setStatus(Idle)
		return err
	}
	setStatus(Idle)
	return nil
}

// clearLocalNetworkStateForServerChange drops nodes/peers/tenant stamp so the
// next login does not show networks from the previous CurrServer (matches CLI
// SwitchServer). Safe when already empty.
func clearLocalNetworkStateForServerChange(reason string) {
	nodesBefore := len(config.GetNodes())
	config.DeleteServerHostPeerCfg()
	config.DeleteNodes()
	config.DeleteClientNodes()
	_ = config.ClearNetclientTenantID()
	if err := config.WriteNodeConfig(); err != nil {
		uiLog(1, "uiapi: failed to write nodes after", reason+":", err.Error())
	}
	if err := config.WriteNetclientConfig(); err != nil {
		uiLog(1, "uiapi: failed to write host after", reason+":", err.Error())
	}
	uiLog(0, fmt.Sprintf(
		"uiapi: cleared local networks before %s (nodes_before=%d)",
		reason, nodesBefore,
	))
}

// ForceLogout clears the Desktop UI session (JWT) so the app returns to login.
// Keeps CurrServer / servers.json — callers demote the host entry for re-register.
// Used when the server deletes this host or force-logs out a disabled account.
func ForceLogout() {
	cancelSessionRestore()
	if !isSessionActive() {
		_ = clearSession(true)
		setStatus(Idle)
		return
	}
	uiLog(0, "uiapi: forcing logout after remote host delete or account disable")
	setStatus(Closing)
	// Host may already be gone remotely; skip unregister (false).
	if err := releaseSessionFn(false, false); err != nil {
		uiLog(1, "uiapi: error releasing session on forced logout:", err.Error())
	}
	if err := clearSession(true); err != nil {
		uiLog(0, "uiapi: error clearing session on forced logout:", err.Error())
	}
	setStatus(Idle)
}

func getServer(w http.ResponseWriter, r *http.Request) {
	writeCurrentServerResponse(w)
}

// getSession returns the current UI session and configured server details
// (same payload as GET /server). Desktop should use APIHost for Netmaker HTTP.
func getSession(w http.ResponseWriter, r *http.Request) {
	writeCurrentServerResponse(w)
}

func writeCurrentServerResponse(w http.ResponseWriter) {
	server, username, authToken := sessionToken()
	if server == "" {
		server = getCurrServerName()
	}
	tenantID := sessionTenantID()
	resp := GetServerResponse{
		Status:     getStatus(),
		Server:     server,
		API:        currentServerAPI(server),
		APIHost:    currentServerAPIHost(server),
		Username:   username,
		AuthToken:  authToken,
		TenantID:   tenantID,
		Registered: isRegistered(server),
	}
	if isSessionActive() {
		resp.ServerConfig = serverConfig()
		if getStatus() == Restoring {
			resp.RestorePhase = GetRestorePhase()
		}
		resp.WantIGW = config.GetDesiredWantIGW(username, tenantID)
		resp.AutoExit = config.GetDesiredAutoExit(username, tenantID)
		resp.DesiredEgressID = config.GetDesiredEgressID(username, tenantID)
		resp.DesiredExitNetwork = config.GetDesiredExitNetwork(username, tenantID)
		resp.DesiredNetworks = desiredNetworksForSession(username, tenantID)
		if notice := GetSessionNotice(); notice.Code != "" {
			resp.Notice = &notice
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		uiLog(0, "uiapi: failed to encode server/session response:", err.Error())
	}
}

// desiredNetworksForSession returns the user's auto-reconnect set, truncated
// the same way restoreDesiredConnections does when RAC is single-network.
func desiredNetworksForSession(username, tenantID string) []string {
	desired := config.GetDesiredNetworks(username, tenantID)
	if RestrictToSingleNetwork() && len(desired) > 1 {
		desired = append([]string(nil), desired[len(desired)-1:]...)
	}
	if len(desired) == 0 {
		return nil
	}
	return desired
}

// currentServerAPI returns the API host:port from servers.json (Server.API).
// Prefer servers.json; if missing for a self-hosted domain, return api.<server>.
// Empty CurrServer (Settings clear) must not adopt the sole servers.json entry —
// ResolveServer("") would otherwise leak MSP API and Desktop would re-bind.
func currentServerAPI(server string) string {
	if server == "" {
		server = getCurrServerName()
	}
	if server == "" {
		return ""
	}
	if api := configuredServerAPI(server); api != "" {
		return api
	}
	// Tenant IDs have no dots — leave empty so Desktop uses SaaS URL templates.
	base := strings.TrimPrefix(strings.TrimSpace(server), "api.")
	if base == "" || !strings.Contains(base, ".") {
		return ""
	}
	return config.NormalizeServerAPI("api." + base)
}

// currentServerAPIHost returns servers.json Server.APIHost for Desktop HTTP.
func currentServerAPIHost(server string) string {
	if server == "" {
		server = getCurrServerName()
	}
	if server == "" {
		return ""
	}
	srv := config.GetServer(server)
	if srv == nil {
		return ""
	}
	host := strings.TrimSpace(srv.APIHost)
	host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// Fall back to API when APIHost was corrupted to the tenant map key.
	if !config.IsUsableServerAPI(host, server) {
		if api := configuredServerAPI(server); api != "" {
			return config.NormalizeServerHost(api)
		}
		return ""
	}
	return host
}

// configuredServerAPI returns servers.json API (host:port) for the current server context.
func configuredServerAPI(server string) string {
	if server == "" {
		server = getCurrServerName()
	}
	if server == "" {
		return ""
	}
	if srv := config.GetServer(server); srv != nil && strings.TrimSpace(srv.API) != "" {
		api := config.NormalizeServerAPI(srv.API)
		if config.IsUsableServerAPI(api, server) {
			return api
		}
	}
	return ""
}

func configureSession(w http.ResponseWriter, r *http.Request) {
	var req ConfigureSessionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.AuthToken = strings.TrimSpace(req.AuthToken)
	req.TenantID = strings.TrimSpace(req.TenantID)
	if req.Username == "" || req.AuthToken == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !isServerSet("") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	server := configuredServer()
	cancelSessionRestore()
	setStatus(Loading)
	defer func() {
		if getStatus() == Loading {
			setStatus(Running)
		}
	}()

	_, prevUser, _ := sessionToken()
	prevTenant := sessionTenantID()
	handoff := isSessionHandoff(prevUser, prevTenant, req.Username, req.TenantID)
	// Classic Desktop / wake re-auth often omits tenant_id. Keep the session
	// tenant so desired-state restore and device headers stay keyed correctly.
	if !handoff && req.TenantID == "" && prevTenant != "" && prevUser == req.Username {
		req.TenantID = prevTenant
	}
	uiLog(0, fmt.Sprintf(
		"uiapi PUT /session begin server=%q user=%q tenant=%q prev_tenant=%q handoff=%v enrolled=%v token_len=%d",
		server, req.Username, req.TenantID, prevTenant, handoff,
		config.IsRegisteredToServer(server), len(req.AuthToken),
	))

	// Verify server version before registering the host so an old controller
	// never receives a Desktop enrollment. Do this before handoff unregister:
	// a failed check must not DELETE the host (sleep/wake re-PUT used to).
	cfg, err := fetchServerConfig(r.Context(), server, req.Username, req.AuthToken, req.TenantID)
	if err != nil {
		slog.Debug("uiapi PUT /session compatibility check failed",
			"error", err, "server", server, "user", req.Username, "tenant", req.TenantID)
		uiLog(0, "uiapi: failed to fetch server config for compatibility check:", err.Error())
		setStatus(Idle)
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: "unable to verify server version; try again"})
		return
	}
	if !IsDesktopServerCompatible(cfg.Version) {
		setStatus(Idle)
		respondServerIncompatible(w, cfg.Version)
		return
	}

	if handoff {
		// Unregister under the previous user's JWT so the next user/tenant can enroll.
		if err := releaseSessionFn(false, true); err != nil {
			uiLog(1, "uiapi: failed to disconnect prior session before handoff:", err.Error())
		}
		if err := clearSession(true); err != nil {
			uiLog(1, "uiapi: failed to clear prior session before handoff:", err.Error())
		}
		// Drop restore snapshots for the departing account/tenant so the next
		// login does not reconnect their networks (desired state is not server-
		// scoped, and ReleaseSession only clears when tunnels were up).
		if prevUser != "" && prevUser != req.Username {
			if err := config.ClearUserDesiredConnections(prevUser); err != nil {
				uiLog(1, "uiapi: failed to clear prior user desired connections:", err.Error())
			} else {
				uiLog(0, "uiapi: cleared desired connections for prior user", prevUser)
			}
		} else if prevUser != "" {
			if err := config.ClearDesiredState(prevUser, prevTenant); err != nil {
				uiLog(1, "uiapi: failed to clear prior tenant desired connections:", err.Error())
			} else {
				uiLog(0, "uiapi: cleared desired connections for prior tenant", prevTenant)
			}
		}
	} else if host := config.Netclient(); host != nil {
		if owner := strings.TrimSpace(host.OwnerUsername); owner != "" && owner != req.Username {
			// Prior user already logged out (no in-memory handoff) but this host
			// is still enrolled under them — drop their restore snapshot so
			// login as a different account does not reconnect their networks.
			if err := config.ClearUserDesiredConnections(owner); err != nil {
				uiLog(1, "uiapi: failed to clear owner desired connections:", err.Error())
			} else {
				uiLog(0, "uiapi: cleared desired connections for previous host owner", owner)
			}
		}
	}

	if err := registerSession(server, req.Username, req.AuthToken, req.Password, req.TenantID); err != nil {
		uiLog(0, "uiapi: PUT /session register failed:", err.Error())
		setStatus(Idle)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}

	setSession(req.Username, req.AuthToken, req.TenantID, cfg)
	// Session is configured: clear the logout latch even when restore is skipped
	// (empty desired). Otherwise peer sync strips Connected after a manual Connect.
	endSessionRelease()
	username, tenantID := req.Username, req.TenantID
	resetting := registrationResetPending()
	// "Setting up… / Registering this device" only for a real RegisterDevice
	// enroll. Server-context rebuilds still reset the daemon but keep the
	// normal restore UI (existing devices were wrongly labeled every login).
	enrolling := resetting && registrationEnrollmentPending()
	hasRestoreWork := sessionHasRestoreWork(username, tenantID)

	// SaaS Switch Tenant / empty desired: nothing to reconnect. Do not hold
	// status=restoring for the Windows daemon reset (5–7s) — GUI was showing
	// Restoring even when restoreDesiredConnections is a no-op. Register already
	// finished above; run the reset in the background.
	if !hasRestoreWork {
		SetRestorePhase("")
		setStatus(Running)
		slog.Debug("uiapi session configured (skip restore)",
			"user", req.Username, "tenant", req.TenantID, "server", server,
			"restore_pending", resetting, "enrolling", enrolling)
		uiLog(0, fmt.Sprintf(
			"uiapi: PUT /session skip restore (no desired networks/exit) user=%q tenant=%q enrolling=%v reset_pending=%v",
			req.Username, req.TenantID, enrolling, resetting,
		))
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		resetDone := applyRegistrationReset()
		go func(resetDone <-chan struct{}) {
			if resetDone != nil {
				<-resetDone
			}
		}(resetDone)
		return
	}

	// Return immediately so the GUI can show a registration/restore transition.
	// The daemon rebuild runs after this response is flushed, and reconnect
	// waits for that rebuild so it does not race a half-torn interface.
	setStatus(Restoring)
	restoreGen := beginSessionRestore()
	if enrolling {
		SetRestorePhase(RestorePhaseRegister)
	}
	slog.Debug("uiapi session configured",
		"user", req.Username, "tenant", req.TenantID, "server", server,
		"restore_pending", resetting, "enrolling", enrolling)
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	resetDone := applyRegistrationReset()
	go func(gen uint64, username, tenantID string, resetDone <-chan struct{}) {
		if resetDone != nil {
			slog.Debug("uiapi waiting for registration in-process reset before restore")
			<-resetDone
			slog.Debug("uiapi registration in-process reset done; starting restore")
		}
		if err := restoreDesiredConnections(username, tenantID); err != nil {
			slog.Warn("uiapi failed to restore previous connections", "error", err)
		}
		finishSessionRestore(gen)
	}(restoreGen, username, tenantID, resetDone)
}

func releaseSession(w http.ResponseWriter, r *http.Request) {
	clearToken := r.URL.Query().Get("clear_token") == "true"
	// SaaS Switch Tenant soft-clear: demote CurrServer so the next PUT /session
	// re-registers instead of skipping enroll and failing pull as unauthorized.
	// MSP same-server tenant switches use leave+register and must not pass this.
	demoteServer := r.URL.Query().Get("demote_server") == "true"
	uiLog(0, fmt.Sprintf(
		"uiapi DELETE /session clear_token=%v demote_server=%v curr=%q enrolled=%v",
		clearToken, demoteServer, config.CurrServer, config.IsRegisteredToServer(config.CurrServer),
	))
	cancelSessionRestore()
	setStatus(Closing)
	// Logout tears down tunnels and clears the JWT when clear_token is set.
	// Do not DELETE the host: same-user re-login must keep enrollment and
	// network membership. Unregister only on user/tenant handoff (PUT /session).
	// App-quit keep-token must not unregister or session restore breaks.
	if err := releaseSessionFn(false, false); err != nil {
		slog.Warn("uiapi error releasing session", "error", err)
	}
	clearErr := clearSession(clearToken)
	if clearErr != nil {
		slog.Warn("uiapi error clearing session", "error", clearErr)
	}
	if demoteServer && clearToken && clearErr == nil {
		demoteCurrServerEnrollment()
	} else if demoteServer {
		uiLog(0, fmt.Sprintf(
			"uiapi: demote_server requested but skipped (clear_token=%v clear_err=%v)",
			clearToken, clearErr != nil,
		))
	}
	setStatus(Idle)
	if clearErr != nil {
		// A surviving session file would auto-login on next launch.
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: clearErr.Error()})
		return
	}
	slog.Debug("uiapi logout complete")
	w.WriteHeader(http.StatusOK)
}

// demoteCurrServerEnrollment turns the current servers.json entry into a
// Settings-style partial so IsRegisteredToServer is false until re-register.
func demoteCurrServerEnrollment() {
	server := config.CurrServer
	if server == "" {
		uiLog(0, "uiapi: demote_server skipped; CurrServer empty")
		return
	}
	wasEnrolled := config.IsRegisteredToServer(server)
	kept := config.DemoteServerToPartial(server)
	if kept == "" {
		uiLog(0, fmt.Sprintf("uiapi: demote_server skipped; no demotable entry for %q (was_enrolled=%v)", server, wasEnrolled))
		return
	}
	config.CurrServer = kept
	if err := config.SetCurrServerCtxInFile(kept); err != nil {
		slog.Warn("uiapi: failed to persist server ctx after demote", "error", err)
	}
	if err := config.WriteServerConfig(); err != nil {
		slog.Warn("uiapi: failed to write servers.json after demote", "error", err)
		return
	}
	uiLog(0, fmt.Sprintf(
		"uiapi: demoted CurrServer enrollment for tenant switch server=%q was_enrolled=%v now_enrolled=%v",
		kept, wasEnrolled, config.IsRegisteredToServer(kept),
	))
}

func listConnectionsHandler(w http.ResponseWriter, r *http.Request) {
	if !isSessionActive() && !isRegistered(serverAddress()) {
		writeSessionRequired(w)
		return
	}
	connections, err := listConnections()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(connections)
}

func activateConnection(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Require a usable Desktop session. Registration alone must not allow
	// connect after logout. A kept JWT with status idle (app quit) also must
	// not allow tray reconnect until login restores the session.
	st := getStatus()
	if !isSessionActive() || st == Idle || st == Closing {
		writeSessionRequired(w)
		return
	}
	disconnect, err := prepareConnect(network)
	if err != nil {
		uiLog(0, "uiapi: POST /connections/"+network+" failed:", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	setStatus(Loading)
	for _, name := range disconnect {
		if err := disconnectNetwork(name); err != nil {
			setStatus(Running)
			uiLog(0, "uiapi: POST /connections/"+network+" failed:", err.Error())
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
			return
		}
	}
	if err := connectNetwork(network); err != nil {
		setStatus(Running)
		// Join-on-connect can pull a node that is already Connected.
		if err.Error() == "node already connected" {
			conn, listErr := listConnections()
			if listErr != nil {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(conn[network])
			return
		}
		if isJITAccessError(err) {
			uiLog(0, "uiapi: POST /connections/"+network+" failed:", err.Error())
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
			return
		}
		if isApprovalAccessError(err) {
			uiLog(0, "uiapi: POST /connections/"+network+" failed:", err.Error())
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
			return
		}
		uiLog(0, "uiapi: POST /connections/"+network+" failed:", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	setStatus(Running)
	conn, err := listConnections()
	if err != nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(conn[network])
}

func deactivateConnection(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	setStatus(Loading)
	if err := disconnectNetwork(network); err != nil {
		setStatus(Running)
		if err.Error() == "node is already disconnected" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	setStatus(Running)
	w.WriteHeader(http.StatusOK)
}

func isJITAccessError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "JIT access required")
}

func isApprovalAccessError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "host approval pending") ||
		strings.Contains(msg, "host approval required") ||
		strings.Contains(msg, "doesn't meet security requirements")
}

func writeSessionRequired(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(ErrorResponse{
		Message: "session required",
		Code:    ErrCodeSessionRequired,
	})
}

func requireSession(w http.ResponseWriter) (server, token string, ok bool) {
	if !isSessionActive() {
		uiLog(0, "uiapi: session required but inactive (JWT expired or not logged in)")
		writeSessionRequired(w)
		return "", "", false
	}
	server, _, token = sessionToken()
	if server == "" {
		server = serverAddress()
	}
	if token == "" {
		uiLog(0, "uiapi: session required but auth token missing")
		writeSessionRequired(w)
		return "", "", false
	}
	return server, token, true
}

func listNetworksHandler(w http.ResponseWriter, r *http.Request) {
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	networks, err := fetchNetworks(server, token)
	if err != nil {
		uiLog(0, "uiapi: GET /networks device API failed:", err.Error())
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	if networks == nil {
		networks = []models.DeviceNetwork{}
	}
	uiLog(1, fmt.Sprintf("uiapi: GET /networks ok server=%s count=%d", server, len(networks)))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(networks)
}

func joinNetworkHandler(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	setStatus(Loading)
	defer setStatus(Running)
	joinStatus, err := joinNetwork(network, server, token)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	if joinStatus == "pending" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "pending"})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func leaveNetworkHandler(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	setStatus(Loading)
	defer setStatus(Running)
	if err := disconnectNetwork(network); err != nil && err.Error() != "node is already disconnected" {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	if err := leaveNetwork(network, server, token); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func cancelJoinHandler(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	setStatus(Loading)
	defer setStatus(Running)
	if err := cancelJoin(network, server, token); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func requestJITHandler(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Reason == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	if err := requestJIT(network, server, token, req.Reason); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func syncHandler(w http.ResponseWriter, r *http.Request) {
	_, token, ok := requireSession(w)
	if !ok {
		return
	}
	setStatus(Loading)
	defer setStatus(Running)
	if err := syncDevice(token); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: err.Error()})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func writeExitNodeErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	msg := err.Error()
	switch {
	case strings.Contains(msg, "does not have access"),
		strings.Contains(msg, "forbidden"):
		status = http.StatusForbidden
	case strings.Contains(msg, "connect to the network before choosing an exit"):
		status = http.StatusConflict
	case strings.Contains(msg, "not joined"),
		strings.Contains(msg, "is required"),
		strings.Contains(msg, "not found"),
		strings.Contains(msg, "not an active internet"),
		strings.Contains(msg, "cannot select itself"):
		status = http.StatusBadRequest
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorResponse{Message: msg})
}

func listExitNodesHandler(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: "network is required"})
		return
	}
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	nodes, err := listExitNodes(network, server, token)
	if err != nil {
		uiLog(0, "uiapi: GET /networks/"+network+"/exit_nodes failed:", err.Error())
		writeExitNodeErr(w, err)
		return
	}
	if nodes == nil {
		nodes = []models.DeviceExitNode{}
	}
	uiLog(1, fmt.Sprintf("uiapi: GET /networks/%s/exit_nodes ok count=%d", network, len(nodes)))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nodes)
}

func getExitNodeHandler(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: "network is required"})
		return
	}
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	node, err := getSelectedExitNode(network, server, token)
	if err != nil {
		writeExitNodeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if node == nil {
		_ = json.NewEncoder(w).Encode(nil)
		return
	}
	_ = json.NewEncoder(w).Encode(node)
}

func selectExitNodeHandler(w http.ResponseWriter, r *http.Request) {
	network := r.PathValue("network")
	if network == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: "network is required"})
		return
	}
	var req struct {
		EgressID string `json:"egress_id"`
		Auto     bool   `json:"auto"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: "invalid request body"})
		return
	}
	server, token, ok := requireSession(w)
	if !ok {
		return
	}
	var (
		node *models.DeviceExitNode
		err  error
	)
	enforced, enfErr := networkRequiresAutoExit(network, server, token)
	if enfErr != nil {
		// Fail closed: if we cannot learn whether the network requires auto
		// exit, do not allow a manual clear/select that might violate policy.
		uiLog(0, "uiapi: exit auto-select requirement check failed:", enfErr.Error())
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(ErrorResponse{Message: "unable to verify exit node policy; try again"})
		return
	}
	selectingExit := req.Auto || enforced || strings.TrimSpace(req.EgressID) != ""
	if selectingExit {
		if igwNet := ActiveExitNetwork(network); igwNet != "" {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(ErrorResponse{Message: fmt.Sprintf(
				"Exit node selection failed for %s because %s is already using an exit node. %s will remain connected without one",
				network, igwNet, network)})
			return
		}
	}
	if req.Auto || enforced {
		node, err = selectNearestExitNode(network, server, token)
	} else {
		node, err = selectExitNode(network, server, token, req.EgressID)
	}
	if err != nil {
		writeExitNodeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if node == nil {
		_ = json.NewEncoder(w).Encode(nil)
		return
	}
	_ = json.NewEncoder(w).Encode(node)
}
