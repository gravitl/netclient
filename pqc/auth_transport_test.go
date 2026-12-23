package pqc

import (
	"net"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestAuthorizeInboundRejectsEmptyClaimedSender(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerPK := priv.PublicKey()
	auth := &TransportAuth{
		LocalWGPK: "local",
		Peers: []ActualPeer{{
			PublicKey: peerPK,
			OverlayIP: net.ParseIP("10.101.0.2"),
		}},
		LookupIngress: func(remoteIP net.IP) (bool, error) { return true, nil },
	}
	_, err = auth.AuthorizeInbound(&net.TCPAddr{IP: net.ParseIP("10.101.0.2"), Port: 1234}, "", "local")
	if err == nil {
		t.Fatal("expected empty claimed sender to be rejected")
	}
}
