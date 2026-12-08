package nmclient

import (
	"net"
	"testing"

	"github.com/gravitl/netclient/config"
)

func TestPublicIPForProto(t *testing.T) {
	v4 := net.ParseIP("1.2.3.4")
	v6 := net.ParseIP("2001:db8::1")
	if got := publicIPForProto(v4, 4); !got.Equal(v4) {
		t.Fatalf("v4/4: got %v", got)
	}
	if got := publicIPForProto(v4, 6); got != nil {
		t.Fatalf("v4/6: expected nil, got %v", got)
	}
	if got := publicIPForProto(v6, 6); !got.Equal(v6) {
		t.Fatalf("v6/6: got %v", got)
	}
	if got := publicIPForProto(v6, 4); got != nil {
		t.Fatalf("v6/4: expected nil, got %v", got)
	}
}

func TestApplyDetectedPublicIPs(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	cfg := config.Config{}
	cfg.IsStatic = false
	config.UpdateNetclient(cfg)
	config.HostPublicIP = nil
	config.HostPublicIP6 = nil

	ip4 := net.ParseIP("8.8.8.8")
	if !applyDetectedPublicIPs(ip4, nil) {
		t.Fatal("expected change on first IPv4")
	}
	if !config.HostPublicIP.Equal(ip4) {
		t.Fatalf("HostPublicIP=%v", config.HostPublicIP)
	}
	host := config.Netclient()
	if host == nil || !host.EndpointIP.Equal(ip4) {
		t.Fatalf("EndpointIP=%v", host.EndpointIP)
	}
	if applyDetectedPublicIPs(ip4, nil) {
		t.Fatal("expected no change on same IPv4")
	}
}

func TestDetectPublicIPSkipsStatic(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	cfg := config.Config{}
	cfg.IsStatic = true
	cfg.EndpointIP = net.ParseIP("9.9.9.9")
	config.UpdateNetclient(cfg)
	config.HostPublicIP = cfg.EndpointIP

	ip4, _ := DetectPublicIP()
	if !ip4.Equal(cfg.EndpointIP) {
		t.Fatalf("static host should keep HostPublicIP, got %v", ip4)
	}
}
