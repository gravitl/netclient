// Package config provides functions for reading the config.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// LinuxAppDataPath - linux path
	LinuxAppDataPath = "/etc/netclient/"
	// MacAppDataPath - mac path
	MacAppDataPath = "/Applications/Netclient/"
	// WindowsInstallDir holds the 64-bit binary, WinSW, config, and logs.
	WindowsInstallDir = `C:\Program Files\Netclient\`
	// WindowsLegacyDir is the previous install under Program Files (x86).
	WindowsLegacyDir = `C:\Program Files (x86)\Netclient\`
	// Timeout timelimit for obtaining/releasing lockfile
	Timeout = time.Second * 5
	// ConfigLockfile lockfile to control access to config file
	ConfigLockfile = "config.lck"
	// MaxNameLength maximum length of a node name
	MaxNameLength = 62
	// DefaultListenPort default port for wireguard
	DefaultListenPort = 51821
	// DefaultMTU default MTU for wireguard
	DefaultMTU = 1420
)

const (
	UnKnown InitType = iota
	Systemd
	SysVInit
	Runit
	OpenRC
	Initd
)

const (
	// DefaultHostID {0EF230F0-2EAD-4370-B0F9-AFC2D2A039E6} is a fixed string,
	// for creating the unique GUID. It's a meaningless unique GUID here to
	// make sure only one network profile is created.
	DefaultHostID = "0EF230F0-2EAD-4370-B0F9-AFC2D2A039E6"
)

// Initype - the type of init system in use
type InitType int

// String - returns the string representation of the init type
func (i InitType) String() string {
	return [...]string{"unknown", "systemd", "sysvinit", "runit", "openrc", "initd"}[i]
}

var (
	probeHostPort     = getWireGuardListenPort
	hostPortFree      = ncutils.IsPortFree
	persistHost       = WriteNetclientConfig
	hostUpdateMutex   sync.Mutex // serialize server updates without holding the config lock during port probes
	netclientCfgMutex sync.RWMutex
	netclient         Config // netclient contains the netclient config
	// Version - default version string
	Version = "dev"
	// FwClose - firewall manager shutdown func
	FwClose func() = func() {}
	// WgPublicListenPort - host's wireguard public listen port
	WgPublicListenPort int
	// HostPublicIP - host's public ipv4 endpoint
	HostPublicIP net.IP
	// HostPublicIP6 - host's public ipv6 endpoint
	HostPublicIP6 net.IP
	// HostNatType - host's NAT type
	HostNatType string
)

// Config configuration for netclient and host as a whole
type Config struct {
	schema.Host
	PrivateKey        wgtypes.Key          `json:"privatekey" yaml:"privatekey"`
	TrafficKeyPrivate []byte               `json:"traffickeyprivate" yaml:"traffickeyprivate"`
	HostPeers         []wgtypes.PeerConfig `json:"-" yaml:"-"`
	InitType          InitType             `json:"inittype" yaml:"inittype"`
	//for Internet gateway
	OriginalDefaultGatewayIp  net.IP `json:"original_default_gateway_ip_old" yaml:"original_default_gateway_ip_old"`
	OriginalDefaultGatewayIp6 net.IP `json:"original_default_gateway_ip6_old" yaml:"original_default_gateway_ip6_old"`
	CurrGwNmIP                net.IP `json:"curr_gw_nm_ip" yaml:"curr_gw_nm_ip"`
	CurrGwNmIP6               net.IP `json:"curr_gw_nm_ip6" yaml:"curr_gw_nm_ip6"`
	// UnderlayPins - host routes installed via the LAN gateway while an exit is
	// active; persisted so teardown removes exactly these even after a restart.
	UnderlayPins []UnderlayPin `json:"underlay_pins,omitempty" yaml:"underlay_pins,omitempty"`
	//for manage DNS
	DNSManagerType string   `json:"dns_manager_type" yaml:"dns_manager_type"`
	NameServers    []string `json:"name_servers" yaml:"name_servers"`
	DNSSearch      string   `json:"dns_search" yaml:"dns_search"`
	DNSOptions     string   `json:"dns_options" yaml:"dns_options"`
	FwMark         int      `json:"fwmark" yaml:"fwmark"`
}

// UnderlayPin is one host route installed via the LAN. Via is the
// platform-specific next hop the route was installed with.
type UnderlayPin struct {
	IP  string `json:"ip" yaml:"ip"`
	Via string `json:"via" yaml:"via"`
}

func init() {
	Servers = make(map[string]Server)
	Nodes = make(map[string]Node)
}

// UpdateNetclient updates the in memory version of the host configuration
func UpdateNetclient(c Config) {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	setVerbosity(&c)
	netclient = c
}

func setVerbosity(c *Config) {
	if c.Verbosity != logger.Verbosity {
		slog.Info("Logging verbosity updated to", "verbosity", strconv.Itoa(logger.Verbosity))
		logger.Verbosity = c.Verbosity
	}
	ncutils.SetVerbosity(c.Verbosity)
}

func UpdateHost(host *schema.Host) (resetInterface, restart, sendHostUpdate bool) {
	if host == nil {
		return
	}
	hostUpdateMutex.Lock()
	hostCfg := HostSnapshot()
	if host.ListenPort != 0 && hostCfg.ListenPort != host.ListenPort {
		// First, check the actual port on the WireGuard interface
		actualPort, err := probeHostPort(ncutils.GetInterfaceName())
		if err == nil {
			// Successfully got the actual port from the interface
			switch {
			case actualPort == host.ListenPort:
				// Interface is already using the server's port, just update local config
				// No restart needed since interface is already using the correct port
			case actualPort == hostCfg.ListenPort:
				// Interface is using the current config port, but server wants a different port
				// Check if the new port is free before restarting
				isPortFree := hostPortFree(host.ListenPort)
				if isPortFree {
					// Port is free, we need to restart to use the new port
					restart = true
				} else {
					// Port is in use by something else, send host update with actual port
					host.ListenPort = actualPort
					sendHostUpdate = true
					// No restart needed since we're keeping the current port
				}
			default:
				// Interface is using a different port than both server and config
				// Send host update with actual port
				host.ListenPort = actualPort
				sendHostUpdate = true
				// No restart needed since we're keeping the current port
			}
		} else {
			// Failed to get port from interface, check if port is free
			isPortFree := hostPortFree(host.ListenPort)
			if isPortFree {
				// Port is free, we need to restart to use the new port
				restart = true
			} else {
				// Port is in use, send host update with current config port
				host.ListenPort = hostCfg.ListenPort
				sendHostUpdate = true
				// No restart needed since we're keeping the current port
			}
		}
	}
	resetInterface = mergeHost(host)
	hostUpdateMutex.Unlock()
	persistHost()
	return
}

func mergeHost(host *schema.Host) (resetInterface bool) {
	netclientCfgMutex.Lock()
	hostCfg := &netclient
	if host.MTU != 0 && hostCfg.MTU != host.MTU {
		resetInterface = true
	}
	// do not update fields that should not be changed by server
	host.OS = hostCfg.OS
	host.OSFamily = hostCfg.OSFamily
	host.OSVersion = hostCfg.OSVersion
	host.KernelVersion = hostCfg.KernelVersion
	host.FirewallInUse = hostCfg.FirewallInUse
	host.DaemonInstalled = hostCfg.DaemonInstalled
	host.ID = hostCfg.ID
	host.Version = hostCfg.Version
	host.MacAddress = hostCfg.MacAddress
	host.PublicKey = hostCfg.PublicKey
	host.TrafficKeyPublic = hostCfg.TrafficKeyPublic
	// don't update any public ports coming from server,overwrite the values
	host.WgPublicListenPort = hostCfg.WgPublicListenPort
	if !host.IsStatic {
		// don't update nil endpoint
		if host.EndpointIP == nil {
			host.EndpointIP = hostCfg.EndpointIP
		}
		if host.EndpointIPv6 == nil {
			host.EndpointIPv6 = hostCfg.EndpointIPv6
		}
	}

	// store password before updating
	host.HostPass = hostCfg.HostPass
	// Posture identity is client-authoritative; never accept server copies.
	host.EntraDeviceID = hostCfg.EntraDeviceID
	host.SerialNumber = hostCfg.SerialNumber
	host.HardwareUUID = hostCfg.HardwareUUID
	// Preserve locally generated uplink cert fingerprint until the server echoes it.
	if host.TcpProxyCertFingerprint == "" {
		host.TcpProxyCertFingerprint = hostCfg.TcpProxyCertFingerprint
	}
	prevOwner := strings.TrimSpace(hostCfg.OwnerUsername)
	nextOwner := strings.TrimSpace(host.OwnerUsername)
	prevTenant := strings.TrimSpace(hostCfg.TenantID)
	nextTenant := strings.TrimSpace(host.TenantID)
	hostCfg.Host = *host
	setVerbosity(hostCfg)
	netclientCfgMutex.Unlock()
	if prevOwner != nextOwner || prevTenant != nextTenant {
		slog.Debug("UpdateHost identity change",
			"owner_from", prevOwner, "owner_to", nextOwner,
			"tenant_from", prevTenant, "tenant_to", nextTenant,
			"owner_wiped", prevOwner != "" && nextOwner == "")
	}
	return resetInterface
}

// ApplyHostSettings writes only fields changed by check-in. Interfaces are compared by count.
func ApplyHostSettings(before, after schema.Host) {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	applyChange(&netclient.EndpointIP, after.EndpointIP, !netclient.IsStatic && !before.EndpointIP.Equal(after.EndpointIP))
	applyChange(&netclient.EndpointIPv6, after.EndpointIPv6, !netclient.IsStatic && !before.EndpointIPv6.Equal(after.EndpointIPv6))
	applyChange(&netclient.Interfaces, after.Interfaces, len(before.Interfaces) != len(after.Interfaces))
	applyChange(&netclient.WgPublicListenPort, after.WgPublicListenPort, before.WgPublicListenPort != after.WgPublicListenPort)
	applyChange(&netclient.DefaultInterface, after.DefaultInterface, before.DefaultInterface != after.DefaultInterface)
	applyChange(&netclient.FirewallInUse, after.FirewallInUse, before.FirewallInUse != after.FirewallInUse)
	applyChange(&netclient.NatType, after.NatType, before.NatType != after.NatType)
	applyChange(&netclient.Location, after.Location, before.Location != after.Location)
	applyChange(&netclient.CountryCode, after.CountryCode, before.CountryCode != after.CountryCode)
}

func applyChange[T any](field *T, value T, changed bool) {
	if changed {
		*field = value
	}
}

// Netclient returns a pointer to the im memory version of the host configuration
func Netclient() *Config {
	netclientCfgMutex.RLock()
	defer netclientCfgMutex.RUnlock()
	return &netclient
}

// HostSnapshot returns a shallow copy of the current host.
func HostSnapshot() schema.Host {
	netclientCfgMutex.RLock()
	defer netclientCfgMutex.RUnlock()
	return netclient.Host
}

// IsUserOwnedDevice reports whether this host was registered by an end user
// (Desktop/device flow). User devices are not gateways/relays/egress routers.
func IsUserOwnedDevice() bool {
	nc := Netclient()
	return nc != nil && strings.TrimSpace(nc.OwnerUsername) != ""
}

// SetEnablePQC updates the local EnablePQC flag under the config mutex.
func SetEnablePQC(enabled bool) {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	netclient.EnablePQC = enabled
}

// UpdateHostPeers - updates host peer map in the netclient config
func UpdateHostPeers(peers []wgtypes.PeerConfig) {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	netclient.HostPeers = peers
}

// HostPeersSnapshot returns a shallow copy of HostPeers under netclientCfgMutex.
// Prefer this over Netclient().HostPeers when iterating from another goroutine —
// UpdateHostPeers replaces the slice while the mutex is held.
func HostPeersSnapshot() []wgtypes.PeerConfig {
	netclientCfgMutex.RLock()
	defer netclientCfgMutex.RUnlock()
	if len(netclient.HostPeers) == 0 {
		return nil
	}
	out := make([]wgtypes.PeerConfig, len(netclient.HostPeers))
	copy(out, netclient.HostPeers)
	return out
}

func SetNetclientServerContext(id uuid.UUID, tenantID string) {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	if id != uuid.Nil {
		netclient.ID = id
	}
	netclient.TenantID = tenantID
	netclient.HostPeers = []wgtypes.PeerConfig{}
}

func SyncTenantID(hostID uuid.UUID, tenantID string) bool {
	if tenantID == "" || hostID == uuid.Nil {
		return false
	}
	netclientCfgMutex.Lock()
	if hostID != netclient.ID {
		netclientCfgMutex.Unlock()
		return false
	}
	changed := netclient.TenantID != tenantID
	if changed {
		netclient.TenantID = tenantID
	}
	netclientCfgMutex.Unlock()
	if changed {
		_ = WriteNetclientConfig()
	}
	return changed
}

// ClearNetclientTenantID clears the host tenant stamp under the config lock and
// persists it. Returns true when a stamp was present and cleared.
func ClearNetclientTenantID() bool {
	netclientCfgMutex.Lock()
	if strings.TrimSpace(netclient.TenantID) == "" {
		netclientCfgMutex.Unlock()
		return false
	}
	netclient.TenantID = ""
	netclientCfgMutex.Unlock()
	// WriteNetclientConfig takes the lock itself.
	_ = WriteNetclientConfig()
	return true
}

// DeleteServerHostPeerCfg - deletes the host peers for the server
func DeleteServerHostPeerCfg() {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	netclient.HostPeers = []wgtypes.PeerConfig{}
}

// DeleteClientNodes - delete the nodes in client config
func DeleteClientNodes() {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	netclient.Nodes = []string{}
}

// RemoveServerHostPeerCfg - sets remove flag for all peers on the given server peers
func RemoveServerHostPeerCfg() {
	netclient := Netclient()
	if netclient.HostPeers == nil {
		netclient.HostPeers = []wgtypes.PeerConfig{}
		return
	}
	peers := netclient.HostPeers
	for i := range peers {
		peer := peers[i]
		peer.Remove = true
		peers[i] = peer
	}
	netclient.HostPeers = peers
	UpdateNetclient(*netclient)
	_ = WriteNetclientConfig()
}

// SetVersion - sets version for use by other packages
func SetVersion(ver string) {
	Version = ver
}

// ReadNetclientConfig reads the host configuration file and returns it as an instance.
func ReadNetclientConfig() (*Config, error) {
	netclientl := Config{}
	var err error
	defer func() {
		if err == nil {
			netclientCfgMutex.Lock()
			netclient = Config{}
			netclient = netclientl
			netclientCfgMutex.Unlock()
		}
	}()
	lockfile := filepath.Join(os.TempDir(), ConfigLockfile)
	file := GetNetclientPath() + "netclient.json"
	if _, err := os.Stat(file); err != nil {
		if os.IsNotExist(err) {
			if err := os.MkdirAll(GetNetclientPath(), os.ModePerm); err != nil {
				slog.Info("error creating netclient config directory", "error", err.Error())
			}
			if err := os.Chmod(GetNetclientPath(), 0775); err != nil {
				slog.Info("error setting permissions on netclient config directory", "error", err.Error())
			}
			err = WriteNetclientConfig()
			if err != nil {
				logger.FatalLog("failed to initialize netclient config", err.Error())
			}
		} else {
			return nil, err
		}
	}
	if err = Lock(lockfile); err != nil {
		return nil, err
	}
	defer Unlock(lockfile)
	f, ferr := os.Open(file)
	if ferr != nil {
		err = ferr
		return nil, err
	}
	defer f.Close()
	if err = json.NewDecoder(f).Decode(&netclientl); err != nil {
		return nil, err
	}
	return &netclientl, nil
}

// WriteNetclientConfiig writes the in memory host configuration to disk
func WriteNetclientConfig() error {
	netclientCfgMutex.Lock()
	defer netclientCfgMutex.Unlock()
	return WriteJSONAtomic(
		filepath.Join(GetNetclientPath(), "netclient.json"),
		netclient,
		filepath.Join(os.TempDir(), ConfigLockfile),
		0700,
	)
}

// GetNetclientPath - returns path to netclient config directory
func GetNetclientPath() string {
	if runtime.GOOS == "windows" {
		return WindowsInstallDir
	} else if runtime.GOOS == "darwin" {
		return MacAppDataPath
	} else {
		return LinuxAppDataPath
	}
}

// GetNetclientInstallDir returns the directory that holds the Windows binary
// and WinSW files. It is empty on other platforms.
func GetNetclientInstallDir() string {
	if runtime.GOOS == "windows" {
		return WindowsInstallDir
	}
	return ""
}

// GetNetclientInstallPath returns the full path where netclient should be installed based on OS
func GetNetclientInstallPath() string {
	switch runtime.GOOS {
	case "windows":
		return WindowsInstallDir + "netclient.exe"
	case "macos":
		return "/usr/local/bin/netclient"
	default:
		return "/usr/bin/netclient"
	}
}

// Lock creates a lockfile with pid as contents
// if lockfile exists but belongs to defunct process
// the existing lockfile will be deleted and new one created
// if unable to create within TIMEOUT returns error
func Lock(lockfile string) error {
	debug := netclient.Debug
	start := time.Now()
	pid := os.Getpid()
	if debug {
		logger.Log(0, "lock try")
	}
	for {
		if _, err := os.Stat(lockfile); !errors.Is(err, os.ErrNotExist) {
			if debug {
				logger.Log(0, "file exists")
			}
			bytes, err := os.ReadFile(lockfile)
			if err != nil || len(bytes) == 0 {
				_ = os.Remove(lockfile)
			} else {
				var owner int
				if err := json.Unmarshal(bytes, &owner); err != nil {
					_ = os.Remove(lockfile)
				} else {
					if IsPidDead(owner) {
						if err := os.Remove(lockfile); err != nil && debug {
							logger.Log(0, "error removing lockfile", err.Error())
						}
					}
				}
			}
		} else {
			bytes, _ := json.Marshal(pid)
			if err := os.WriteFile(lockfile, bytes, os.ModePerm); err != nil && debug {
				logger.Log(0, "unable to write to lockfile: ", err.Error())
			} else {
				return nil
			}
		}
		if debug {
			logger.Log(0, "unable to get lock")
		}
		if time.Since(start) > Timeout {
			return errors.New("TIMEOUT")
		}
		time.Sleep(time.Millisecond * 100)
	}
}

// Unlock removes a lockfile if contents of lockfile match current pid
// also removes lockfile if owner process is no longer running
// will return TIMEOUT error if timeout exceeded
func Unlock(lockfile string) error {
	var pid int
	debug := netclient.Debug
	start := time.Now()
	if debug {
		logger.Log(0, "unlock try")
	}
	for {
		bytes, err := os.ReadFile(lockfile)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if debug {
				logger.Log(0, "error reading file", err.Error())
			}
			return err
		}
		if debug {
			logger.Log(0, "lockfile exists")
		}
		if err := json.Unmarshal(bytes, &pid); err == nil {
			if pid == os.Getpid() {
				if err := os.Remove(lockfile); err == nil {
					if debug {
						logger.Log(0, "removed lockfile")

					}
					return nil
				} else {
					if debug {
						logger.Log(0, "error removing file", err.Error())
					}
				}
			} else {
				if debug {
					logger.Log(0, "wrong pid")
				}
				if IsPidDead(pid) {
					if err := os.Remove(lockfile); err != nil && debug {
						logger.Log(0, "error removing lockfile", err.Error())
					}
				}
			}
		} else {
			if debug {
				logger.Log(0, "unmarshal err ", err.Error())
			}
		}
		if debug {
			logger.Log(0, "unable to unlock")
		}
		if time.Since(start) > Timeout {
			return errors.New("TIMEOUT")
		}
		time.Sleep(time.Millisecond * 100)
	}
}

// IsPidDead checks if given pid is not running
func IsPidDead(pid int) bool {
	process, err := os.FindProcess(pid)
	if err != nil {
		return true
	}
	//FindProcess always returns err = nil on linux
	err = process.Signal(syscall.Signal(0))
	return errors.Is(err, os.ErrProcessDone)
}

// FormatName ensures name is in character set and is proper length
// Sets name to blank on failure
func FormatName(name string) string {
	if !InCharSet(name) {
		name = ncutils.DNSFormatString(name)
	}
	if len(name) > MaxNameLength {
		name = ncutils.ShortenString(name, MaxNameLength)
	}
	if !InCharSet(name) || len(name) > MaxNameLength {
		logger.Log(1, "could not properly format name, setting to blank")
		name = ""
	}
	return name
}

// InCharSet verifies if all chars in string are part of defined charset
func InCharSet(name string) bool {
	charset := "abcdefghijklmnopqrstuvwxyz1234567890-"
	for _, char := range name {
		if !strings.Contains(charset, strings.ToLower(string(char))) {
			return false
		}
	}
	return true
}

// Convert converts netclient host/node struct to netmaker host/node structs
func Convert(h *Config, n *Node) (models.Host, models.Node) {
	var host models.Host
	var node models.Node
	temp, err := json.Marshal(h)
	if err != nil {
		logger.Log(0, "host marshal error", h.Name, err.Error())
	}
	if err := json.Unmarshal(temp, &host); err != nil {
		logger.Log(0, "host unmarshal err", h.Name, err.Error())
	}
	temp, err = json.Marshal(n)
	if err != nil {
		logger.Log(0, "node marshal error", h.Name, err.Error())
	}
	if err := json.Unmarshal(temp, &node); err != nil {
		logger.Log(0, "node unmarshal err", h.Name, err.Error())
	}
	return host, node
}

// SetFirewall - determine and record firewall in use.
// Respects user's explicit choice if that firewall is still available;
// only auto-detects when no valid firewall has been configured.
func SetFirewall() {
	// Select on a private copy so system probes never hold the config lock.
	netclient := HostSnapshot()
	before := netclient
	defer func() { ApplyHostSettings(before, netclient) }()
	if ncutils.IsWindows() {
		netclient.FirewallInUse = schema.FIREWALL_NETNAT
		return
	}
	if !ncutils.IsLinux() {
		netclient.FirewallInUse = schema.FIREWALL_NONE
		return
	}
	// if user explicitly set a firewall and it's still present, keep it
	switch netclient.FirewallInUse {
	case schema.FIREWALL_IPTABLES:
		if ncutils.IsIPTablesPresent() {
			return
		}
	case schema.FIREWALL_NFTABLES:
		if ncutils.IsNFTablesPresent() {
			return
		}
	}
	// auto-detect: user hasn't set one, or their choice is no longer available
	if ncutils.IsIPTablesPresent() {
		netclient.FirewallInUse = schema.FIREWALL_IPTABLES
	} else if ncutils.IsNFTablesPresent() {
		netclient.FirewallInUse = schema.FIREWALL_NFTABLES
	} else {
		netclient.FirewallInUse = schema.FIREWALL_NONE
	}
}

// FirewallHasChanged - checks if the configured firewall still matches
// what is available on the system.
func FirewallHasChanged() bool {
	netclient := HostSnapshot()
	if ncutils.IsWindows() {
		return netclient.FirewallInUse != schema.FIREWALL_NETNAT
	}
	if !ncutils.IsLinux() {
		// non-Linux should always be FIREWALL_NONE; flag if not set
		return netclient.FirewallInUse != schema.FIREWALL_NONE
	}
	switch netclient.FirewallInUse {
	case schema.FIREWALL_IPTABLES:
		return !ncutils.IsIPTablesPresent()
	case schema.FIREWALL_NFTABLES:
		return !ncutils.IsNFTablesPresent()
	case schema.FIREWALL_NONE:
		// if a firewall becomes available, that's a change
		return ncutils.IsIPTablesPresent() || ncutils.IsNFTablesPresent()
	default:
		// no firewall set yet, needs detection
		return true
	}
}

func WriteJSONAtomic(filePath string, data any, lockfile string, perm os.FileMode) error {
	tmpFile := filePath + ".tmp"
	backupFile := filePath + ".bak"

	// Ensure parent directory exists
	configDir := filepath.Dir(filePath)
	if _, err := os.Stat(configDir); os.IsNotExist(err) {
		if err := os.MkdirAll(configDir, os.ModePerm); err != nil {
			return fmt.Errorf("failed to create config directory: %w", err)
		}
		if err := os.Chmod(configDir, 0775); err != nil {
			logger.Log(0, "error setting permissions on "+configDir, err.Error())
		}
	} else if err != nil {
		return fmt.Errorf("error checking config directory: %w", err)
	}

	// Acquire lock
	if err := Lock(lockfile); err != nil {
		return fmt.Errorf("failed to obtain lockfile: %w", err)
	}
	defer Unlock(lockfile)

	// Write to temp file
	f, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("failed to create temp config file: %w", err)
	}

	j := json.NewEncoder(f)
	j.SetIndent("", "    ")
	if err := j.Encode(data); err != nil {
		f.Close()
		return fmt.Errorf("failed to encode JSON: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("failed to sync file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close temp file: %w", err)
	}

	// Remove old backup if it exists
	_ = os.Remove(backupFile)

	// Backup existing file
	if _, err := os.Stat(filePath); err == nil {
		if err := os.Rename(filePath, backupFile); err != nil {
			return fmt.Errorf("failed to backup file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("error checking existing file: %w", err)
	}

	// Windows-specific rename handling
	if runtime.GOOS == "windows" {
		time.Sleep(50 * time.Millisecond)
		_ = os.Remove(filePath)
	}

	// Rename temp → final
	if err := os.Rename(tmpFile, filePath); err != nil {
		return fmt.Errorf("failed to rename temp file to final: %w", err)
	}

	return nil
}

// getWireGuardListenPort - gets the listen port from the WireGuard interface
// This is a helper function to avoid import cycles
func getWireGuardListenPort(ifaceName string) (int, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := wg.Close(); closeErr != nil {
			logger.Log(0, "got error while closing wgctl: ", closeErr.Error())
		}
	}()
	wgDevice, err := wg.Device(ifaceName)
	if err != nil {
		return 0, err
	}
	return wgDevice.ListenPort, nil
}
