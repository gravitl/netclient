// Package config provides functions for reading the config.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

var serverMutex sync.RWMutex

var serverCtxFile = ".serverctx"

// CurrServer - holds the value of current server of client
var CurrServer string

// serverContextChanged is set when the GUI/CLI switches CurrServer so login can
// drop a stale host JWT and rebuild MQTT against the new broker.
var serverContextChanged atomic.Bool

// MarkServerContextChanged records that CurrServer was changed outside of a
// full register/pull cycle (e.g. desktop POST /server).
func MarkServerContextChanged() {
	serverContextChanged.Store(true)
}

// ConsumeServerContextChanged reports and clears the server-switch flag.
func ConsumeServerContextChanged() bool {
	return serverContextChanged.CompareAndSwap(true, false)
}

// Servers is map of servers indexed by server name
var Servers map[string]Server

// ServerLockFile is a lockfile for controlling access to the server map file on disk
const ServerLockfile = "netclient-servers.lck"

// Server represents a server configuration
type Server struct {
	models.ServerConfig
	Name           string              `json:"name" yaml:"name"`
	MQID           uuid.UUID           `json:"mqid" yaml:"mqid"`
	Nodes          map[string]bool     `json:"nodes" yaml:"nodes"`
	AccessKey      string              `json:"accesskey" yaml:"accesskey"`
	NameServers    []string            `json:"name_servers"`
	DnsNameservers []models.Nameserver `json:"dns_nameservers"`
	// CachedAPIAddrs / CachedBrokerAddrs are last-known control-plane IPs used
	// for LAN underlay pins (and DNS answers) while an internet exit is active.
	CachedAPIAddrs    []string `json:"cached_api_addrs,omitempty"`
	CachedBrokerAddrs []string `json:"cached_broker_addrs,omitempty"`
	// HybridSecret is this host's ML-KEM exchange with the server. It is only changed
	// through EnsureHybridSecret and ConfirmHybridSecret.
	HybridSecret *HybridSecret `json:"hybrid_secret,omitempty"`
}

// TurnConfig - struct to hold turn server config
type TurnConfig struct {
	Server string
	Domain string
	Port   int
}

// ReadServerConf reads the servers configuration file and populates the server map
func ReadServerConf() error {
	serversI := make(map[string]Server)
	var err error
	defer func() {
		if err == nil {
			serverMutex.Lock()
			Servers = serversI
			serverMutex.Unlock()
		}
	}()
	lockfile := filepath.Join(GetNetclientPath(), ServerLockfile)
	file := GetNetclientPath() + "servers.json"
	if err = Lock(lockfile); err != nil {
		return err
	}
	defer Unlock(lockfile)
	f, ferr := os.Open(file)
	if ferr != nil {
		err = ferr
		return err
	}
	defer f.Close()
	if err = json.NewDecoder(f).Decode(&serversI); err != nil {
		return err
	}
	return nil
}

// WriteServerConfig writes server map to disk
func WriteServerConfig() error {
	serverMutex.Lock()
	defer serverMutex.Unlock()
	return WriteJSONAtomic(
		filepath.Join(GetNetclientPath(), "servers.json"),
		Servers,
		filepath.Join(GetNetclientPath(), ServerLockfile),
		0700,
	)
}

// SaveServer updates the server map with current server struct and writes map to disk
func SaveServer(name string, server Server) error {
	UpdateServer(name, server)
	return WriteServerConfig()
}

// UpdateServer updates the in-memory server map
func UpdateServer(name string, server Server) {
	serverMutex.Lock()
	defer serverMutex.Unlock()
	// Race condition fix: callers often write back a copy of the server they
	// took earlier, which could undo a newer ML-KEM exchange. Hybrid is only
	// changed through EnsureHybridSecret and ConfirmHybridSecret.
	if current, ok := Servers[name]; ok {
		server.HybridSecret = current.HybridSecret
	}
	Servers[name] = server
}

// GetServer returns the server struct for the given server name
func GetServer(name string) *Server {
	server, _ := ResolveServer(name)
	return server
}

// IsRegisteredToServer reports whether netclient has a full enrollment for the
// given server. Classic (non-MSP) enrollments set ServerConfig.Server but may
// leave TenantID empty; MSP/SaaS sets TenantID. Partial Settings entries from
// UpsertPartialServer / DemoteServerToPartial leave both empty so they do not
// count until register/pull.
func IsRegisteredToServer(server string) bool {
	srv := GetServer(server)
	if srv == nil {
		return false
	}
	return strings.TrimSpace(srv.TenantID) != "" || strings.TrimSpace(srv.Server) != ""
}

// IsRegistered reports a tenant-bound enrollment for CurrServer.
func IsRegistered() bool {
	return IsRegisteredToServer(CurrServer)
}

// ResolveServerKey returns the servers.json map key for the given identifier.
func ResolveServerKey(id string) string {
	_, key := ResolveServer(id)
	return key
}

// ResolveServer finds a server by map key or by API/Name/Server fields.
// The returned key is always a bare domain (no port) for MQTT / .serverctx identity.
//
// When id is empty, a single configured server is returned (current-context
// lookup). A non-empty id that does not match must not fall back to that
// single server — otherwise POST /server for a new host rewrites the existing
// entry's API while leaving .serverctx unchanged.
func ResolveServer(id string) (*Server, string) {
	id = normalizeServerID(id)
	serverMutex.RLock()
	defer serverMutex.RUnlock()
	if id != "" {
		if server, ok := Servers[id]; ok {
			return copyServerPtr(server), NormalizeServerHost(id)
		}
		for key, server := range Servers {
			if serverIdentifierMatches(server, id) {
				return copyServerPtr(server), NormalizeServerHost(key)
			}
		}
		if !strings.HasPrefix(id, "api.") {
			if server, ok := Servers["api."+id]; ok {
				return copyServerPtr(server), "api." + id
			}
		}
		return nil, ""
	}
	if len(Servers) == 1 {
		for key, server := range Servers {
			return copyServerPtr(server), NormalizeServerHost(key)
		}
	}
	return nil, ""
}

func copyServerPtr(server Server) *Server {
	s := server
	return &s
}

// NormalizeServerHost returns a server identity with no scheme and no port.
// Used for .serverctx, servers.json keys, Name, and MQTT topics.
func NormalizeServerHost(id string) string {
	id = stripServerInput(id)
	if id == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(id); err == nil {
		return host
	}
	if strings.HasPrefix(id, "[") && strings.HasSuffix(id, "]") {
		return strings.Trim(id, "[]")
	}
	return id
}

// IsTenantServerKey reports whether id is a SaaS/MSP tenant map key
// (no DNS dots — typically a UUID) rather than a hostname.
func IsTenantServerKey(id string) bool {
	id = NormalizeServerHost(id)
	return id != "" && !strings.Contains(id, ".")
}

// IsUsableServerAPI reports whether api is a dialable HTTPS host:port.
// Bare tenant map keys (UUID:443) are not usable.
func IsUsableServerAPI(api, serverKey string) bool {
	api = NormalizeServerAPI(api)
	if api == "" {
		return false
	}
	host := NormalizeServerHost(api)
	if host == "" || IsTenantServerKey(host) {
		return false
	}
	key := NormalizeServerHost(serverKey)
	if key != "" && host == key && IsTenantServerKey(key) {
		return false
	}
	return true
}

// PreferExistingServerAPI keeps a known-good API when the incoming value is
// empty, a bare tenant key, or the base domain of an existing api.<base> host.
func PreferExistingServerAPI(existing, incoming string) string {
	existing = NormalizeServerAPI(existing)
	incoming = NormalizeServerAPI(incoming)
	if existing == "" {
		return incoming
	}
	if incoming == "" {
		return existing
	}
	eh := NormalizeServerHost(existing)
	ih := NormalizeServerHost(incoming)
	if eh == ih {
		return existing
	}
	// Keep api.<base> when the controller returns bare <base>.
	if strings.HasPrefix(eh, "api.") && strings.TrimPrefix(eh, "api.") == ih {
		return existing
	}
	// Never replace a DNS API with a tenant-UUID API.
	if IsTenantServerKey(ih) && !IsTenantServerKey(eh) {
		return existing
	}
	return incoming
}

// NormalizeServerAPI returns host:port for HTTPS API calls.
// If the input has no port, :443 is appended.
func NormalizeServerAPI(id string) string {
	id = stripServerInput(id)
	if id == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(id); err == nil {
		return id
	}
	if strings.HasPrefix(id, "[") && strings.HasSuffix(id, "]") {
		return id + ":443"
	}
	return id + ":443"
}

// APIBaseURL returns https://<api> where api is host:port.
func APIBaseURL(api string) string {
	api = strings.TrimSpace(api)
	api = strings.TrimPrefix(api, "https://")
	api = strings.TrimPrefix(api, "http://")
	if api == "" {
		return ""
	}
	return "https://" + api
}

func stripServerInput(id string) string {
	id = strings.TrimSpace(id)
	id = strings.TrimPrefix(id, "https://")
	id = strings.TrimPrefix(id, "http://")
	if i := strings.Index(id, "/"); i >= 0 {
		id = id[:i]
	}
	return strings.TrimSuffix(id, "/")
}

func normalizeServerID(id string) string {
	return NormalizeServerHost(id)
}

func serverIdentifierMatches(srv Server, id string) bool {
	id = NormalizeServerHost(id)
	if id == "" {
		return false
	}
	for _, candidate := range []string{srv.Name, srv.Server, srv.API} {
		if NormalizeServerHost(candidate) == id {
			return true
		}
	}
	return false
}

func canonicalServerKey(values ...string) string {
	for _, value := range values {
		if id := NormalizeServerHost(value); id != "" {
			return id
		}
	}
	return ""
}

// UpsertPartialServer stores domain identity + API host:port before full registration.
// Leaves ServerConfig.Server and TenantID empty so IsRegisteredToServer stays
// false until register. domain is stored without a leading "api." label
// (Name / map key); api keeps the full API host.
func UpsertPartialServer(domain, api string) error {
	domain = NormalizeServerHost(domain)
	domain = strings.TrimPrefix(domain, "api.")
	api = NormalizeServerAPI(api)
	if domain == "" || api == "" {
		return fmt.Errorf("server domain and API are required")
	}
	serverMutex.Lock()
	existing, ok := Servers[domain]
	if !ok {
		existing = Server{Nodes: make(map[string]bool)}
	}
	existing.Name = domain
	existing.API = api
	if host, _, err := net.SplitHostPort(api); err == nil {
		existing.APIHost = host
	} else {
		existing.APIHost = api
	}
	Servers[domain] = existing
	// Drop legacy host:port keys for the same domain.
	for key := range Servers {
		if key != domain && NormalizeServerHost(key) == domain {
			delete(Servers, key)
		}
	}
	serverMutex.Unlock()
	return WriteServerConfig()
}

// AlignCurrServer sets CurrServer to the resolved servers.json key when possible.
// An empty CurrServer is an explicit Desktop Settings clear — do not adopt the
// sole servers.json entry (MSP single-server would immediately re-bind).
func AlignCurrServer() {
	if strings.TrimSpace(CurrServer) == "" {
		return
	}
	if _, key := ResolveServer(CurrServer); key != "" {
		if CurrServer != key {
			CurrServer = key
			_ = SetCurrServerCtxInFile(key)
		}
		return
	}
	serverMutex.RLock()
	var onlyKey string
	for key := range Servers {
		onlyKey = key
		break
	}
	serverMutex.RUnlock()
	if onlyKey != "" {
		CurrServer = onlyKey
		_ = SetCurrServerCtxInFile(onlyKey)
	}
}

func GetServerByAPIHost(apiHost string) *Server {
	serverMutex.RLock()
	defer serverMutex.RUnlock()
	for _, server := range Servers {
		if server.APIHost == apiHost {
			return &server
		}
	}
	return nil
}

// GetServers - gets all the server names host has registered to.
func GetServers() (servers []string) {
	serverMutex.RLock()
	defer serverMutex.RUnlock()
	for key := range Servers {
		servers = append(servers, key)
	}
	return
}

// GetCurrServerCtxFromFile - gets current server context from file
func GetCurrServerCtxFromFile() (string, error) {
	d, err := os.ReadFile(filepath.Join(GetNetclientPath(), serverCtxFile))
	if err != nil {
		return "", err
	}
	return normalizeServerID(string(d)), nil
}

// SetCurrServerCtxInFile - sets the current server context in the file
func SetCurrServerCtxInFile(server string) error {
	return os.WriteFile(filepath.Join(GetNetclientPath(), serverCtxFile), []byte(server), os.ModePerm)
}

// SetServerCtx - sets netclient's server context
func SetServerCtx() {
	currServer, err := GetCurrServerCtxFromFile()
	if err == nil {
		// Empty .serverctx is an explicit clear (Desktop Settings). Do not
		// adopt the sole servers.json entry via AlignCurrServer.
		if currServer == "" {
			CurrServer = ""
			return
		}
		if _, key := ResolveServer(currServer); key != "" {
			CurrServer = key
			if key != currServer {
				_ = SetCurrServerCtxInFile(key)
			}
			return
		}
	}
	AlignCurrServer()
}

// DeleteServer deletes the specified server name from the server map
func DeleteServer(k string) {
	serverMutex.Lock()
	defer serverMutex.Unlock()
	delete(Servers, k)
}

// DemoteServerToPartial turns a fully registered server entry into a Settings-
// style partial (domain + API only, Server and TenantID cleared). Desktop can
// still show the saved server after the host is deleted remotely;
// IsRegisteredToServer becomes false so the next login re-registers. Returns
// the map key kept, or "" if demotion was not possible (missing entry / no API).
func DemoteServerToPartial(id string) string {
	_, key := ResolveServer(id)
	if key == "" {
		key = NormalizeServerHost(id)
		key = strings.TrimPrefix(key, "api.")
	}
	if key == "" {
		return ""
	}
	serverMutex.Lock()
	defer serverMutex.Unlock()
	existing, ok := Servers[key]
	if !ok {
		for k, srv := range Servers {
			if serverIdentifierMatches(srv, id) || serverIdentifierMatches(srv, key) {
				existing = srv
				key = k
				ok = true
				break
			}
		}
	}
	if !ok {
		return ""
	}
	api := NormalizeServerAPI(existing.API)
	if api == "" {
		api = NormalizeServerAPI(existing.APIHost)
	}
	if api == "" {
		return ""
	}
	domain := NormalizeServerHost(existing.Name)
	domain = strings.TrimPrefix(domain, "api.")
	if domain == "" {
		domain = strings.TrimPrefix(NormalizeServerHost(key), "api.")
	}
	if domain == "" {
		return ""
	}
	partial := Server{
		Name:  domain,
		Nodes: make(map[string]bool),
		ServerConfig: models.ServerConfig{
			API: api,
		},
	}
	if host, _, err := net.SplitHostPort(api); err == nil {
		partial.APIHost = host
	} else {
		partial.APIHost = api
	}
	// Prefer the canonical domain key used by POST /server / .serverctx.
	delete(Servers, key)
	for k := range Servers {
		if k != domain && NormalizeServerHost(k) == domain {
			delete(Servers, k)
		}
	}
	Servers[domain] = partial
	return domain
}

// UpdateServerConfig updates the in memory server map with values provided from netmaker server
func UpdateServerConfig(cfg *models.ServerConfig) {
	serverMutex.Lock()
	defer serverMutex.Unlock()
	if cfg == nil {
		return
	}
	key := canonicalServerKey(CurrServer, cfg.Server, cfg.API)
	if key == "" {
		return
	}
	cfg.Server = key
	server, ok := Servers[key]
	if !ok {
		for existingKey, existing := range Servers {
			if !serverIdentifierMatches(existing, key) {
				continue
			}
			server = existing
			ok = true
			// Migrate off legacy host:port map keys.
			if existingKey != key {
				delete(Servers, existingKey)
			}
			break
		}
	}
	if !ok {
		server = Server{}
		server.Nodes = make(map[string]bool)
	}
	api := PreferExistingServerAPI(server.API, cfg.API)
	if api == "" {
		api = PreferExistingServerAPI("", key)
	}
	// Never persist a bare tenant UUID as the dialable API.
	if !IsUsableServerAPI(api, key) {
		api = PreferExistingServerAPI(server.API, "")
	}
	if IsUsableServerAPI(api, key) {
		cfg.API = api
		if host, _, err := net.SplitHostPort(api); err == nil {
			cfg.APIHost = host
		} else {
			cfg.APIHost = NormalizeServerHost(api)
		}
	} else if IsUsableServerAPI(server.API, key) {
		cfg.API = NormalizeServerAPI(server.API)
		if server.APIHost != "" {
			cfg.APIHost = server.APIHost
		}
	}
	// A payload that omits the metrics port must not clobber a known-good one.
	// Register responses carry no port, and every consumer reads 0 as "unset"
	// and falls back to 51821, so storing the 0 makes the next pull see a port
	// change that was never made.
	if cfg.MetricsPort == 0 {
		cfg.MetricsPort = server.MetricsPort
	}
	server.Name = key
	server.MQID = netclient.ID
	server.ServerConfig = *cfg
	Servers[key] = server
}

func SwitchToRemainingServer() {
	for _, name := range GetServers() {
		srvCfg := GetServer(name)
		if srvCfg == nil {
			continue
		}
		_ = SetCurrServerCtxInFile(name)
		CurrServer = name
		SetNetclientServerContext(srvCfg.MQID, srvCfg.TenantID)
		slog.Info("switched netclient server context", "server", name)
		return
	}

	// no servers left to switch to; clear the stale context
	_ = SetCurrServerCtxInFile("")
	CurrServer = ""
	SetNetclientServerContext(uuid.Nil, "")
}
