package nmclient

import (
	"net"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPreserveConnectedFlags(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	_, _ = config.ReadNetclientConfig()

	config.SetNodes([]models.Node{{
		CommonNode: models.CommonNode{Network: "a", Connected: true},
	}, {
		CommonNode: models.CommonNode{Network: "b", Connected: false},
	}})

	PreserveConnectedFlags([]models.Node{{
		CommonNode: models.CommonNode{Network: "a", Connected: false},
	}, {
		CommonNode: models.CommonNode{Network: "b", Connected: true},
	}, {
		CommonNode: models.CommonNode{Network: "c", Connected: true},
	}})

	nodes := config.GetNodes()
	if !nodes["a"].Connected {
		t.Fatal("a should stay connected")
	}
	if nodes["b"].Connected {
		t.Fatal("b should stay disconnected")
	}
	if !nodes["c"].Connected {
		t.Fatal("c should keep server connected flag")
	}
}

func TestApplyPeerUpdateConfig(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	if filepath.Clean(config.GetNetclientPath()) != filepath.Clean(dir) {
		t.Fatalf("path not set")
	}
	_, _ = config.ReadNetclientConfig()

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
	config.UpdateNetclient(host)
	_ = config.WriteNetclientConfig()

	config.CurrServer = "srv"
	srv := config.Server{
		Name:         "srv",
		ServerConfig: models.ServerConfig{Server: "srv", API: "api.example.com"},
	}
	config.UpdateServer("srv", srv)
	_ = config.WriteServerConfig()

	config.SetNodes([]models.Node{{
		CommonNode: models.CommonNode{Network: "net1", Connected: true, Address: mustCIDR(t, "10.0.0.1/32")},
	}})
	_ = config.WriteNodeConfig()

	update := models.HostPeerUpdate{
		Peers: []wgtypes.PeerConfig{{
			PublicKey:  peerPriv.PublicKey(),
			AllowedIPs: []net.IPNet{mustCIDR(t, "10.0.0.0/8")},
		}},
		Nodes: []models.Node{{
			CommonNode: models.CommonNode{Network: "net1", Connected: false, Address: mustCIDR(t, "10.0.0.1/32")},
		}},
		Host: schema.Host{ListenPort: 51820},
		ServerConfig: models.ServerConfig{
			Server: "srv", API: "api.example.com", MetricsPort: 51821,
		},
		ChangeDefaultGw: true,
	}

	result, err := ApplyPeerUpdateConfig(update, ApplyPullHooks{})
	if err != nil {
		t.Fatalf("ApplyPeerUpdateConfig: %v", err)
	}
	if !result.ChangeDefaultGw {
		t.Fatal("expected ChangeDefaultGw")
	}
	if len(config.Netclient().HostPeers) != 1 {
		t.Fatalf("peers = %d", len(config.Netclient().HostPeers))
	}
	if !config.GetNodes()["net1"].Connected {
		t.Fatal("connected flag should be preserved")
	}
}

func mustCIDR(t *testing.T, cidr string) net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	return *n
}
