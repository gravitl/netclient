package nmclient

import (
	"crypto/rand"
	"errors"
	"os"
	"runtime"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/posture"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/logic"
	"github.com/gravitl/netmaker/schema"
	"golang.org/x/crypto/nacl/box"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// EnsureLocalHostDefaults fills missing local host identity fields (ID, name,
// keys, etc.) the same way desktop cmd.checkConfig does on process start.
// Safe for mobile: no daemon/firewall side effects, and MAC/port failures are
// best-effort rather than fatal.
func EnsureLocalHostDefaults() error {
	host := config.Netclient()
	if host == nil {
		return errors.New("netclient config not loaded")
	}
	saveRequired := false

	sysInfo := logic.GetOSInfo()
	if host.OS != sysInfo.OS {
		host.OS = sysInfo.OS
		saveRequired = true
	}
	if host.OSFamily != sysInfo.OSFamily {
		host.OSFamily = sysInfo.OSFamily
		saveRequired = true
	}
	if host.OSVersion != sysInfo.OSVersion {
		host.OSVersion = sysInfo.OSVersion
		saveRequired = true
	}
	if host.KernelVersion != sysInfo.KernelVersion {
		host.KernelVersion = sysInfo.KernelVersion
		saveRequired = true
	}
	if host.Version != config.Version {
		host.Version = config.Version
		saveRequired = true
	}
	host.IPForwarding = true

	if host.ID == uuid.Nil {
		logger.Log(0, "setting netclient hostid")
		host.ID = uuid.New()
		if host.HostPass == "" {
			host.HostPass = ncutils.RandomString(32)
		}
		saveRequired = true
	}
	if host.HostPass == "" {
		host.HostPass = ncutils.RandomString(32)
		saveRequired = true
	}
	if host.Name == "" {
		name, err := os.Hostname()
		if err != nil || name == "" {
			name = ncutils.RandomString(12)
		}
		host.Name = config.FormatName(name)
		saveRequired = true
	}

	if host.MacAddress == nil || host.MacAddress.String() == "" {
		mac, err := ncutils.GetMacAddr()
		switch {
		case err != nil || len(mac) == 0:
			host.MacAddress = ncutils.RandomMacAddress()
		case runtime.GOOS == "darwin" && mac[0].String() == "ac:de:48:00:11:22":
			if len(mac) > 1 {
				host.MacAddress = mac[1]
			} else {
				host.MacAddress = ncutils.RandomMacAddress()
			}
		default:
			host.MacAddress = mac[0]
		}
		saveRequired = true
	}

	if (host.PrivateKey == wgtypes.Key{}) {
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return err
		}
		host.PrivateKey = priv
		host.PublicKey = schema.WgKey{Key: priv.PublicKey()}
		saveRequired = true
	}
	if host.Interface == "" {
		host.Interface = ncutils.GetInterfaceName()
		saveRequired = true
	}
	if host.ListenPort == 0 {
		if port, err := ncutils.GetFreePort(config.DefaultListenPort, host.ListenPort, true); err == nil {
			host.ListenPort = port
		} else {
			host.ListenPort = config.DefaultListenPort
		}
		saveRequired = true
	}
	if host.MTU == 0 {
		host.MTU = config.DefaultMTU
		saveRequired = true
	}
	if len(host.TrafficKeyPrivate) == 0 {
		pub, priv, err := box.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		privBytes, err := ncutils.ConvertKeyToBytes(priv)
		if err != nil {
			return err
		}
		pubBytes, err := ncutils.ConvertKeyToBytes(pub)
		if err != nil {
			return err
		}
		host.TrafficKeyPrivate = privBytes
		host.TrafficKeyPublic = pubBytes
		saveRequired = true
	}

	if posture.ApplyIdentityIfChanged(&host.Host) {
		saveRequired = true
	}

	if !saveRequired {
		return nil
	}
	config.UpdateNetclient(*host)
	return config.WriteNetclientConfig()
}
