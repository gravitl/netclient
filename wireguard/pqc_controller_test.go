package wireguard

import (
	"net"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestSanitizePeerEndpointClearsNilIP(t *testing.T) {
	cfg := wgtypes.PeerConfig{
		Endpoint: &net.UDPAddr{Port: 51820},
	}
	sanitizePeerEndpoint(&cfg)
	if cfg.Endpoint != nil {
		t.Fatal("expected nil endpoint IP to be cleared")
	}
}

func TestSanitizePeerEndpointKeepsValidEndpoint(t *testing.T) {
	cfg := wgtypes.PeerConfig{
		Endpoint: &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 51820},
	}
	sanitizePeerEndpoint(&cfg)
	if cfg.Endpoint == nil || cfg.Endpoint.IP.String() != "203.0.113.10" {
		t.Fatal("expected valid endpoint to be kept")
	}
}
