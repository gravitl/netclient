package uiapi

import (
	"os"
	"testing"
)

// TestMain points the legacy desktop config dir at a temp dir so no test can
// read or delete the real shared netmaker-rac files.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "uiapi-legacy-")
	if err != nil {
		panic(err)
	}
	SetLegacyConfigPathForTest(dir)
	code := m.Run()
	SetLegacyConfigPathForTest("")
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
