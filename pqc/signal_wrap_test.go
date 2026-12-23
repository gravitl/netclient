package pqc

import (
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestWrapUnwrapSignalPayload(t *testing.T) {
	a, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("pqc-inner-frame")
	aPub := a.PublicKey()
	bPub := b.PublicKey()
	wrapped, err := WrapSignalPayload(a[:], bPub[:], aPub.String(), bPub.String(), "PQC_EXCHANGE", plain)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapSignalPayload(b[:], aPub[:], aPub.String(), bPub.String(), "PQC_EXCHANGE", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(plain) {
		t.Fatalf("got %q", got)
	}
}

func TestUnwrapSignalPayloadRejectsWrongPeer(t *testing.T) {
	a, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	aPub := a.PublicKey()
	bPub := b.PublicKey()
	wrapped, err := WrapSignalPayload(a[:], bPub[:], aPub.String(), bPub.String(), "PQC_INVALIDATE", []byte("meta"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapSignalPayload(c[:], aPub[:], aPub.String(), bPub.String(), "PQC_INVALIDATE", wrapped); err == nil {
		t.Fatal("expected decrypt failure for unrelated peer")
	}
}
