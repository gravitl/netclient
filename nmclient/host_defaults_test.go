package nmclient

import (
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
)

func TestEnsureLocalHostDefaultsSetsHostID(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	if _, err := config.ReadNetclientConfig(); err != nil {
		t.Fatal(err)
	}
	host := config.Netclient()
	if host == nil {
		t.Fatal("expected host config")
	}
	if host.ID != uuid.Nil {
		t.Fatalf("expected empty host id before defaults, got %s", host.ID)
	}

	if err := EnsureLocalHostDefaults(); err != nil {
		t.Fatal(err)
	}
	host = config.Netclient()
	if host.ID == uuid.Nil {
		t.Fatal("expected host id to be set")
	}
	if host.HostPass == "" {
		t.Fatal("expected host pass")
	}
	if host.Name == "" {
		t.Fatal("expected host name")
	}
	if len(host.TrafficKeyPrivate) == 0 || len(host.TrafficKeyPublic) == 0 {
		t.Fatal("expected traffic keys")
	}
	var zero [32]byte
	if host.PrivateKey == zero {
		t.Fatal("expected wireguard private key")
	}
}
