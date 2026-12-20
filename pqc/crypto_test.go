package pqc

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestXWingRoundTrip(t *testing.T) {
	sk, err := GenerateXWingKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Zero()
	ss1, ct, err := XWingEncapsulate(sk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	defer zero(ss1)
	ss2, err := XWingDecapsulate(sk, ct)
	if err != nil {
		t.Fatal(err)
	}
	defer zero(ss2)
	if !bytes.Equal(ss1, ss2) {
		t.Fatalf("shared secrets differ")
	}
	if len(ss1) != 32 || len(ct) != xwingCTSize {
		t.Fatalf("unexpected sizes ss=%d ct=%d", len(ss1), len(ct))
	}
}

func TestDeriveSessionKeysDomainSeparation(t *testing.T) {
	ss := make([]byte, 32)
	for i := range ss {
		ss[i] = byte(i + 1)
	}
	keys, err := DeriveSessionKeys(ss, []byte("transcript-a"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keys.PSK[:], keys.MAC[:]) {
		t.Fatal("psk and mac must differ")
	}
	if bytes.Equal(keys.PSK[:], keys.Confirm[:]) {
		t.Fatal("psk and confirm must differ")
	}
	if bytes.Equal(keys.MAC[:], keys.Activate[:]) {
		t.Fatal("mac and activate must differ")
	}
}

func TestCanonicalTranscriptStable(t *testing.T) {
	p := TranscriptParts{
		Version: ProtocolVersion, Suite: AlgorithmSuite,
		ExchangeID: []byte{1, 2, 3}, InitiatorWGPK: "a", ResponderWGPK: "b",
		PeerXWingPK: []byte{9}, Ciphertext: []byte{8}, Capabilities: []byte{7},
	}
	a := CanonicalTranscript(p)
	b := CanonicalTranscript(p)
	if !bytes.Equal(a, b) {
		t.Fatal("transcript not stable")
	}
	p.Epoch = 2
	if bytes.Equal(a, CanonicalTranscript(p)) {
		t.Fatal("transcript must bind epoch")
	}
}

func TestSelectInitiator(t *testing.T) {
	if !SelectInitiator("aaa", "bbb") {
		t.Fatal("expected aaa to initiate")
	}
	if SelectInitiator("zzz", "aaa") {
		t.Fatal("expected aaa peer to initiate")
	}
}

func TestOverlayFromAllowedIPsIgnoresSubnets(t *testing.T) {
	_, wide, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	_, host, err := net.ParseCIDR("10.1.2.3/32")
	if err != nil {
		t.Fatal(err)
	}
	ip := OverlayFromAllowedIPs([]net.IPNet{*wide, *host})
	if ip == nil || ip.String() != "10.1.2.3" {
		t.Fatalf("got %v", ip)
	}
}

func TestResolvePeerByOverlayIP(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := priv.PublicKey()
	peers := []ActualPeer{{
		PublicKey: pk,
		OverlayIP: net.ParseIP("10.101.0.2"),
		AllowedIPs: []net.IPNet{
			{IP: net.ParseIP("10.101.0.2"), Mask: net.CIDRMask(32, 32)},
			{IP: net.ParseIP("192.168.1.0"), Mask: net.CIDRMask(24, 24)},
		},
	}}
	_, ok := ResolvePeerByOverlayIP(peers, net.ParseIP("192.168.1.5"))
	if ok {
		t.Fatal("must not match egress subnet addresses")
	}
	got, ok := ResolvePeerByOverlayIP(peers, net.ParseIP("10.101.0.2"))
	if !ok || got.PublicKey != pk {
		t.Fatal("expected overlay host match")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	payload := EncodeCapabilities(CapabilitiesPayload{
		Version: ProtocolVersion, Suite: AlgorithmSuite, Enabled: true, LocalWGPK: "abc", InstanceID: "id",
	})
	frame, err := EncodeFrame(MsgCapabilities, payload)
	if err != nil {
		t.Fatal(err)
	}
	decoded, rest, err := DecodeFrame(frame)
	if err != nil || len(rest) != 0 {
		t.Fatalf("decode err=%v rest=%d", err, len(rest))
	}
	if decoded.Type != MsgCapabilities {
		t.Fatal("type")
	}
	caps, err := DecodeCapabilities(decoded.Payload)
	if err != nil || !caps.Enabled || caps.LocalWGPK != "abc" {
		t.Fatalf("caps %+v err=%v", caps, err)
	}
}

func TestShouldAcceptInvalidation(t *testing.T) {
	installed := time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC)
	st := &PeerPQState{VerifiedProtected: true, InstalledAt: installed}
	ok, _ := ShouldAcceptInvalidation(st, InvalidateSignal{
		RecoveryID:     "r1",
		FromHostPubKey: "peer",
		ToHostPubKey:   "local",
		TimeStamp:      time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
	}, "inst", "local", time.Date(2020, 1, 3, 0, 0, 0, 0, time.UTC))
	if ok {
		t.Fatal("should reject stale invalidate against newer session")
	}
	ok, why := ShouldAcceptInvalidation(st, InvalidateSignal{
		RecoveryID:     "r2",
		FromHostPubKey: "peer",
		ToHostPubKey:   "other",
	}, "inst", "local", time.Date(2020, 1, 3, 0, 0, 0, 0, time.UTC))
	if ok || why != "recipient_mismatch" {
		t.Fatalf("should reject wrong recipient, ok=%v why=%s", ok, why)
	}
}

func TestClampRotationInterval(t *testing.T) {
	if ClampRotationInterval(time.Second) != MinRotationInterval {
		t.Fatal("min")
	}
	if ClampRotationInterval(48*time.Hour) != MaxRotationInterval {
		t.Fatal("max")
	}
}
