package uiapi

import (
	"os"
	"path/filepath"
	"runtime"

	"github.com/gravitl/netclient/config"
)

// GetConfigPath returns the netclient config directory (single source of truth for uiapi files).
// Tests may override via SetConfigPathForTest.
func GetConfigPath() string {
	if p := configPathForTest; p != "" {
		return p
	}
	return config.GetNetclientPath()
}

// configPathForTest, when non-empty, redirects session/config file I/O for tests.
var configPathForTest string

// SetConfigPathForTest redirects GetConfigPath. Pass "" to restore the default.
func SetConfigPathForTest(dir string) {
	configPathForTest = dir
}

// legacyPathForTest, when non-empty, redirects the legacy desktop config dir
// for tests so they never touch the real shared directory.
var legacyPathForTest string

// SetLegacyConfigPathForTest redirects legacyDesktopConfigPath. Pass "" to restore.
func SetLegacyConfigPathForTest(dir string) {
	legacyPathForTest = dir
}

func legacyDesktopConfigPath() string {
	if legacyPathForTest != "" {
		return legacyPathForTest
	}
	switch runtime.GOOS {
	case "windows":
		return filepath.Join("C:\\", "Users", "Public", "netmaker-rac")
	case "darwin":
		return filepath.Join("/", "Users", "Shared", "netmaker-rac")
	default:
		return filepath.Join("/", "opt", "netmaker-rac")
	}
}

// legacyUISessionPath is the pre-migration .uisession.json that
// migrateLegacyConfig copies into the config dir when the destination is missing.
func legacyUISessionPath() string {
	return filepath.Join(legacyDesktopConfigPath(), ".uisession.json")
}

func ensureConfigDir() error {
	return os.MkdirAll(GetConfigPath(), 0775)
}

func migrateLegacyFile(dest, src string, perm os.FileMode) {
	if _, err := os.Stat(dest); err == nil {
		return
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return
	}
	if err := ensureConfigDir(); err != nil {
		return
	}
	_ = os.WriteFile(dest, data, perm)
}

func migrateLegacyConfig() {
	migrateLegacyFile(
		filepath.Join(GetConfigPath(), ".uisession.json"),
		legacyUISessionPath(),
		0600,
	)
}
