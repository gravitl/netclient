package mobile

import (
	"net"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type testListener struct {
	configs int
	status  int
	errors  int
}

func (t *testListener) OnTunnelConfigUpdated(cfg *TunnelConfig) { t.configs++ }
func (t *testListener) OnStatusChanged(status *Status)         { t.status++ }
func (t *testListener) OnError(code int, message string)       { t.errors++ }

func TestInitializeAndTunnelConfig(t *testing.T) {
	dir := t.TempDir()
	c := NewClient()
	l := &testListener{}
	c.SetListener(l)

	if err := c.Initialize(dir); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer func() { _ = c.Close() }()

	if filepath.Clean(config.GetNetclientPath()) != filepath.Clean(dir) {
		t.Fatalf("config path = %q, want %q", config.GetNetclientPath(), dir)
	}

	status := c.GetStatus()
	if status == nil || !status.Initialized {
		t.Fatalf("expected initialized status, got %#v", status)
	}
	if host := config.Netclient(); host == nil || host.ID == uuid.Nil {
		t.Fatal("expected host id after Initialize")
	}

	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerPriv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	host := config.Config{}
	host.ID = uuid.New()
	host.PrivateKey = priv
	host.ListenPort = 51821
	host.MTU = 1420
	host.HostPeers = []wgtypes.PeerConfig{{
		PublicKey:  peerPriv.PublicKey(),
		AllowedIPs: []net.IPNet{mustCIDR(t, "10.0.0.0/8")},
	}}
	config.UpdateNetclient(host)
	if err := config.WriteNetclientConfig(); err != nil {
		t.Fatal(err)
	}

	config.SetNodes([]models.Node{{
		CommonNode: models.CommonNode{
			ID:        uuid.New(),
			Network:   "mynet",
			Connected: true,
			Address:   mustCIDR(t, "100.64.0.2/32"),
		},
	}})
	if err := config.WriteNodeConfig(); err != nil {
		t.Fatal(err)
	}

	cfg := c.GetTunnelConfig()
	if cfg.PrivateKey == "" {
		t.Fatal("expected private key in tunnel config")
	}
	if cfg.Addresses.Len() != 1 {
		t.Fatalf("addresses len = %d, want 1", cfg.Addresses.Len())
	}
	if cfg.Peers.Len() != 1 {
		t.Fatalf("peers len = %d, want 1", cfg.Peers.Len())
	}

	networks := c.GetNetworks()
	if networks.Len() != 1 {
		t.Fatalf("networks len = %d, want 1", networks.Len())
	}
	if err := c.Disconnect("mynet"); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	cfg = c.GetTunnelConfig()
	if cfg.Peers.Len() != 0 {
		t.Fatalf("peers after disconnect = %d, want 0", cfg.Peers.Len())
	}
	if err := c.Connect("mynet"); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	cfg = c.GetTunnelConfig()
	if cfg.Peers.Len() != 1 {
		t.Fatalf("peers after connect = %d, want 1", cfg.Peers.Len())
	}
}

func TestEnrollRequiresInit(t *testing.T) {
	c := NewClient()
	if err := c.Enroll("not-a-token"); err == nil {
		t.Fatal("expected error when not initialized")
	}
}

func TestParseEnrollmentViaNmclient(t *testing.T) {
	// Covered indirectly: uninitialized client rejects enroll before token parse.
	c := NewClient()
	_ = c.Initialize(t.TempDir())
	defer func() { _ = c.Close() }()
	if err := c.Enroll("!!!not-base64!!!"); err == nil {
		t.Fatal("expected invalid token error")
	}
}

func mustCIDR(t *testing.T, s string) net.IPNet {
	t.Helper()
	_, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return *ipnet
}
