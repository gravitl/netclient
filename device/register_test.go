package device

import (
	"path/filepath"
	"testing"

	"github.com/gravitl/netclient/config"
)

func TestConfigureServerAPISeedsPartialServer(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	if filepath.Clean(config.GetNetclientPath()) != filepath.Clean(dir) {
		t.Fatalf("path not set")
	}

	domain, err := ConfigureServerAPI("api.nm.example.nip.io")
	if err != nil {
		t.Fatal(err)
	}
	if domain != "nm.example.nip.io" {
		t.Fatalf("domain = %q", domain)
	}
	if config.CurrServer != domain {
		t.Fatalf("CurrServer = %q", config.CurrServer)
	}
	srv := config.GetServer(domain)
	if srv == nil {
		t.Fatal("expected server entry")
	}
	if !config.IsUsableServerAPI(srv.API, domain) {
		t.Fatalf("API not usable: %q", srv.API)
	}
	if srv.APIHost != "api.nm.example.nip.io" && srv.API != "api.nm.example.nip.io:443" {
		t.Fatalf("unexpected API/APIHost: api=%q host=%q", srv.API, srv.APIHost)
	}
}
