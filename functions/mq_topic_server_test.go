package functions

import (
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/stretchr/testify/assert"
)

func TestMQTopicServer(t *testing.T) {
	tenant := "abdc97c9-a332-4979-9220-99d1da3c753b"
	serverName := tenant + ".app.prod.netmaker.io"
	prev := config.Servers
	config.Servers = map[string]config.Server{
		tenant:           {Name: tenant, MQServerName: serverName},
		"nm.example.com": {Name: "nm.example.com"},
	}
	defer func() { config.Servers = prev }()

	// Tenant-keyed entry: topics use the server's own name.
	assert.Equal(t, serverName, mqTopicServer(tenant))
	// A topic-parsed SERVER_NAME resolves to the same entry.
	assert.Equal(t, serverName, mqTopicServer(serverName))
	// Entries without MQServerName keep using the name as before.
	assert.Equal(t, "nm.example.com", mqTopicServer("nm.example.com"))
	// Unknown servers are passed through.
	assert.Equal(t, "other.example.com", mqTopicServer("other.example.com"))
}
