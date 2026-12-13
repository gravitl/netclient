package config

import (
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func uuidMustParse(s string) uuid.UUID {
	id, err := uuid.Parse(s)
	if err != nil {
		panic(err)
	}
	return id
}

func TestResolveServerByAPIAlias(t *testing.T) {
	Servers = map[string]Server{
		"api.example.com": {
			Name: "api.example.com",
			ServerConfig: models.ServerConfig{
				Server: "api.example.com",
				API:    "api.example.com",
			},
		},
	}
	defer func() { Servers = make(map[string]Server) }()

	_, key := ResolveServer("example.com")
	assert.Equal(t, "api.example.com", key)

	_, key = ResolveServer("api.example.com")
	assert.Equal(t, "api.example.com", key)

	server, key := ResolveServer("https://api.example.com")
	require.NotNil(t, server)
	assert.Equal(t, "api.example.com", key)
}

func TestResolveServerDoesNotFallbackToUnrelatedSingleServer(t *testing.T) {
	Servers = map[string]Server{
		"comms.netmaker.io": {
			Name: "comms.netmaker.io",
			ServerConfig: models.ServerConfig{
				Server:  "comms.netmaker.io",
				API:     "api.comms.netmaker.io:443",
				APIHost: "api.comms.netmaker.io",
			},
		},
	}
	defer func() { Servers = make(map[string]Server) }()

	server, key := ResolveServer("nm.137-184-60-234.nip.io")
	assert.Nil(t, server)
	assert.Empty(t, key)

	server, key = ResolveServer("api.nm.137-184-60-234.nip.io")
	assert.Nil(t, server)
	assert.Empty(t, key)

	// Empty id may still resolve the sole configured server (current context).
	server, key = ResolveServer("")
	require.NotNil(t, server)
	assert.Equal(t, "comms.netmaker.io", key)
}

func TestDemoteServerToPartialKeepsDomainAndAPI(t *testing.T) {
	Servers = map[string]Server{
		"example.com": {
			Name: "example.com",
			MQID: uuidMustParse("11111111-1111-1111-1111-111111111111"),
			Nodes: map[string]bool{
				"net1": true,
			},
			ServerConfig: models.ServerConfig{
				Server:  "example.com",
				API:     "api.example.com:443",
				APIHost: "api.example.com",
			},
		},
	}
	CurrServer = "example.com"
	defer func() {
		Servers = make(map[string]Server)
		CurrServer = ""
	}()

	kept := DemoteServerToPartial("example.com")
	require.Equal(t, "example.com", kept)
	srv := GetServer("example.com")
	require.NotNil(t, srv)
	assert.Equal(t, "example.com", srv.Name)
	assert.Equal(t, "api.example.com:443", srv.API)
	assert.Empty(t, srv.Server, "registration identity must clear so re-login re-registers")
	assert.Equal(t, uuid.Nil, srv.MQID)
	assert.Empty(t, srv.Nodes)
	assert.False(t, IsRegisteredToServer("example.com"), "demoted partial must not count as enrolled")
}

func TestIsRegisteredToServerClassicEnrollmentEmptyTenant(t *testing.T) {
	Servers = map[string]Server{
		"nm.example.com": {
			Name: "nm.example.com",
			ServerConfig: models.ServerConfig{
				Server:  "nm.example.com",
				API:     "api.nm.example.com:443",
				APIHost: "api.nm.example.com",
				// Classic non-MSP: enrolled identity is Server, TenantID empty.
				TenantID: "",
			},
		},
	}
	defer func() { Servers = make(map[string]Server) }()

	assert.True(t, IsRegisteredToServer("nm.example.com"),
		"classic enrollment with Server set must count even when TenantID is empty")

	// Desktop Settings partial: API only, no Server / TenantID.
	Servers["nm.example.com"] = Server{
		Name: "nm.example.com",
		ServerConfig: models.ServerConfig{
			API:     "api.nm.example.com:443",
			APIHost: "api.nm.example.com",
		},
	}
	assert.False(t, IsRegisteredToServer("nm.example.com"),
		"partial Settings entry must not count as enrolled")

	assert.False(t, IsRegisteredToServer("missing.example.com"))
}

func TestDemoteServerToPartialMissingReturnsEmpty(t *testing.T) {
	Servers = map[string]Server{}
	defer func() { Servers = make(map[string]Server) }()
	assert.Empty(t, DemoteServerToPartial("missing.example.com"))
}

func TestIsTenantServerKeyAndUsableAPI(t *testing.T) {
	tenant := "abdc97c9-a332-4979-9220-99d1da3c753b"
	assert.True(t, IsTenantServerKey(tenant))
	assert.False(t, IsTenantServerKey("nm.example.com"))
	assert.False(t, IsTenantServerKey("api-"+tenant+".app.prod.netmaker.io"))

	assert.False(t, IsUsableServerAPI(tenant, tenant))
	assert.False(t, IsUsableServerAPI(tenant+":443", tenant))
	assert.True(t, IsUsableServerAPI("api-"+tenant+".app.prod.netmaker.io", tenant))
	assert.True(t, IsUsableServerAPI("api.nm.example.com:443", "nm.example.com"))
}

func TestPreferExistingServerAPIKeepsApiPrefix(t *testing.T) {
	assert.Equal(t,
		"api.nm.example.com:443",
		PreferExistingServerAPI("api.nm.example.com:443", "nm.example.com"),
	)
	assert.Equal(t,
		"api.nm.example.com:443",
		PreferExistingServerAPI("api.nm.example.com:443", "nm.example.com:443"),
	)
	tenant := "abdc97c9-a332-4979-9220-99d1da3c753b"
	good := "api-" + tenant + ".app.prod.netmaker.io:443"
	assert.Equal(t, good, PreferExistingServerAPI(good, tenant))
	assert.Equal(t, good, PreferExistingServerAPI(good, tenant+":443"))
}

func TestUpdateServerConfigDoesNotClobberApiPrefixWithBaseDomain(t *testing.T) {
	Servers = map[string]Server{
		"nm.example.com": {
			Name: "nm.example.com",
			ServerConfig: models.ServerConfig{
				Server:  "nm.example.com",
				API:     "api.nm.example.com:443",
				APIHost: "api.nm.example.com",
			},
		},
	}
	CurrServer = "nm.example.com"
	defer func() {
		Servers = make(map[string]Server)
		CurrServer = ""
	}()

	UpdateServerConfig(&models.ServerConfig{
		Server: "nm.example.com",
		API:    "nm.example.com",
	})
	assert.Equal(t, "api.nm.example.com:443", Servers["nm.example.com"].API)
	assert.Equal(t, "api.nm.example.com", Servers["nm.example.com"].APIHost)
}

func TestUpdateServerConfigRecordsMQServerNameForTenantKey(t *testing.T) {
	tenant := "abdc97c9-a332-4979-9220-99d1da3c753b"
	serverName := tenant + ".app.prod.netmaker.io"
	api := "api-" + tenant + ".app.prod.netmaker.io:443"
	Servers = map[string]Server{
		tenant: {Name: tenant, ServerConfig: models.ServerConfig{API: api}},
	}
	CurrServer = tenant
	defer func() {
		Servers = make(map[string]Server)
		CurrServer = ""
	}()

	UpdateServerConfig(&models.ServerConfig{Server: serverName, API: api})
	assert.Equal(t, tenant, Servers[tenant].Name)
	assert.Equal(t, tenant, Servers[tenant].Server)
	assert.Equal(t, serverName, Servers[tenant].MQServerName)
	// Messages carry SERVER_NAME in the topic; it must resolve to the entry.
	assert.Equal(t, tenant, GetServer(serverName).Name)

	// A payload that only echoes the key (register response) keeps the name.
	UpdateServerConfig(&models.ServerConfig{Server: tenant, API: api})
	assert.Equal(t, serverName, Servers[tenant].MQServerName)
}

func TestUpdateServerConfigNoMQServerNameWhenKeyIsServerName(t *testing.T) {
	Servers = map[string]Server{}
	CurrServer = "nm.example.com"
	defer func() {
		Servers = make(map[string]Server)
		CurrServer = ""
	}()

	UpdateServerConfig(&models.ServerConfig{Server: "nm.example.com", API: "api.nm.example.com:443"})
	assert.Equal(t, "", Servers["nm.example.com"].MQServerName)
}

func TestUpdateServerConfigDoesNotPersistTenantUUIDAsAPI(t *testing.T) {
	tenant := "abdc97c9-a332-4979-9220-99d1da3c753b"
	good := "api-" + tenant + ".app.prod.netmaker.io:443"
	Servers = map[string]Server{
		tenant: {
			Name: tenant,
			ServerConfig: models.ServerConfig{
				Server:  tenant,
				API:     good,
				APIHost: "api-" + tenant + ".app.prod.netmaker.io",
			},
		},
	}
	CurrServer = tenant
	defer func() {
		Servers = make(map[string]Server)
		CurrServer = ""
	}()

	UpdateServerConfig(&models.ServerConfig{
		Server: tenant,
		API:    tenant,
	})
	assert.Equal(t, good, Servers[tenant].API)
	assert.Equal(t, "api-"+tenant+".app.prod.netmaker.io", Servers[tenant].APIHost)
}

func TestUpdateServerConfigKeepsMetricsPortWhenPayloadOmitsIt(t *testing.T) {
	Servers = map[string]Server{
		"api.example.com": {
			Name: "api.example.com",
			ServerConfig: models.ServerConfig{
				Server:      "api.example.com",
				API:         "api.example.com",
				MetricsPort: 51821,
			},
		},
	}
	CurrServer = "api.example.com"
	defer func() {
		Servers = make(map[string]Server)
		CurrServer = ""
	}()

	// A register response carries no metrics port; keeping the stored one is
	// what stops the next pull from seeing a change and restarting the daemon.
	UpdateServerConfig(&models.ServerConfig{
		Server: "api.example.com",
		API:    "api.example.com",
	})
	assert.Equal(t, 51821, Servers["api.example.com"].MetricsPort)

	UpdateServerConfig(&models.ServerConfig{
		Server:      "api.example.com",
		API:         "api.example.com",
		MetricsPort: 51822,
	})
	assert.Equal(t, 51822, Servers["api.example.com"].MetricsPort)
}
