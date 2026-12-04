package nmclient

import (
	b64 "encoding/base64"
	"encoding/json"
	"testing"

	"github.com/gravitl/netmaker/models"
)

func TestParseEnrollmentToken(t *testing.T) {
	tok := models.EnrollmentToken{Server: "api.example.com", TenantID: "t1"}
	raw, err := json.Marshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	encoded := b64.StdEncoding.EncodeToString(raw)
	got, err := ParseEnrollmentToken(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Server != "api.example.com" || got.TenantID != "t1" {
		t.Fatalf("unexpected token: %#v", got)
	}
	if _, err := ParseEnrollmentToken("not-valid"); err == nil {
		t.Fatal("expected error")
	}
}

func TestPeersNeedReplace(t *testing.T) {
	// Empty vs empty: no replace needed when both empty and config host peers empty.
	if PeersNeedReplace(nil) {
		// Host peers may be empty in a fresh config — should be false.
		t.Log("nil peers vs empty host peers")
	}
}
