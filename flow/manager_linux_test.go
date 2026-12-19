package flow_test

import (
	"testing"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/dns/querycache"
	"github.com/gravitl/netclient/flow"
	"github.com/gravitl/netmaker/models"
)

func TestManagerRetriesFailedStart(t *testing.T) {
	server, servers := config.CurrServer, config.Servers
	t.Cleanup(func() { config.CurrServer, config.Servers = server, servers })
	config.CurrServer = "flow.test"
	config.Servers = map[string]config.Server{
		config.CurrServer: {ServerConfig: models.ServerConfig{GRPC: "127.0.0.1:0"}},
	}

	m := flow.GetManager()
	defer m.Stop()
	for attempt := 1; attempt <= 2; attempt++ {
		if err := m.Start(nil); err == nil {
			t.Errorf("Start attempt %d succeeded without a reachable server", attempt)
		}
	}

	cache := querycache.GetManager()
	now := time.Now()
	cache.Record("192.0.2.1", "disabled.test", now)
	if got := cache.Lookup("192.0.2.1", now); got != "" {
		t.Errorf("query cache enabled after failed Start: %q", got)
	}
}
