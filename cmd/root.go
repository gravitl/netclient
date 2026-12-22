// Package cmd command line for netclient
/*
Copyright © 2022 Netmaker Team <info@netmaker.io>
*/
package cmd

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/functions"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/posture"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/logic"
	"github.com/gravitl/netmaker/schema"
	"github.com/gravitl/netmaker/utils"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gopkg.in/yaml.v3"
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "netclient",
	Short: "Netmaker's netclient agent and CLI",
	Long: `Netmaker's netclient agent and CLI to manage wireguard networks

Join, leave, connect and disconnect from netmaker wireguard networks.`,
	// Uncomment the following line if your bare application
	// has an action associated with it:
	//Run: func(cmd *cobra.Command, args []string) {},
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)
	// Here you will define your flags and configuration settings.
	// Cobra supports persistent flags, which, if defined here,
	// will be global for your application.

	rootCmd.PersistentFlags().IntP("verbosity", "v", 0, "set logging verbosity 0-4")
	viper.BindPFlags(rootCmd.Flags())

	// Cobra also supports local flags, which will only run
	// when this action is called directly.
}

func initConfig() {
	flags := viper.New()
	flags.BindPFlags(rootCmd.Flags())
	// version / build-info are safe for non-root and need no host config or WG iface.
	if isReadOnlyInfoCommand() {
		return
	}
	// Desktop builds refuse `use` in PreRunE; skip root/config so that message shows.
	if functions.IsDesktopBuild() && matchedRootCommand("use") {
		return
	}
	InitConfig(flags)
	if isUninstallCommand() {
		return
	}
	nc := wireguard.NewNCIface(config.Netclient(), config.GetNodes())
	nc.Name = "netmaker-test"
	port := 0
	nc.Config.ListenPort = &port
	if runtime.GOOS == "darwin" {
		nc.Name = "utun70"
	}
	nc.IsTestIface = true
	if err := nc.Create(); err != nil {
		slog.Error("failed to create interface, is wireguard installed?", "error", err)
		os.Exit(1)
	}
	nc.Close()
}

func migrateConfigFile() error {
	//config
	configFile := config.GetNetclientPath() + "netclient.yml"
	_, err := os.Stat(configFile)
	if err == nil {
		netclientl := config.Config{}
		f, err := os.Open(configFile)
		if err != nil {
			slog.Error("error opening the config.yml file", "error", err.Error())
			return err
		}
		if err = yaml.NewDecoder(f).Decode(&netclientl); err != nil {
			slog.Error("error decoding the config.yml file", "error", err.Error())
			f.Close()
			return err
		}
		f.Close()
		config.UpdateNetclient(netclientl)
		err = config.WriteNetclientConfig()
		if err == nil {
			err = os.Remove(configFile)
			if err != nil {
				slog.Error("error removing the config.yml file", "error", err.Error())
			}
			return nil
		}
		return err
	}
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func migrateNodeFile() error {
	//node
	nodeFile := config.GetNetclientPath() + "nodes.yml"
	_, err := os.Stat(nodeFile)
	if err == nil {
		nodesI := make(config.NodeMap)
		f, err := os.Open(nodeFile)
		if err != nil {
			slog.Error("error opening the nodes.yml file", "error", err.Error())
			return err
		}
		if err = yaml.NewDecoder(f).Decode(&nodesI); err != nil {
			slog.Error("error decoding the nodes.yml file", "error", err.Error())
			f.Close()
			return err
		}
		f.Close()
		for k, v := range nodesI {
			config.UpdateNodeMap(k, v)
		}
		err = config.WriteNodeConfig()
		if err == nil {
			err = os.Remove(nodeFile)
			if err != nil {
				slog.Error("error removing the nodes.yml file", "error", err.Error())
			}
			return nil
		}
		return err
	}
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func migrateServerFile() error {
	//server
	serverFile := config.GetNetclientPath() + "servers.yml"
	_, err := os.Stat(serverFile)
	if err == nil {
		serversI := make(map[string]config.Server)
		f, err := os.Open(serverFile)
		if err != nil {
			slog.Error("error opening the servers.yml file", "error", err.Error())
			return err
		}
		if err = yaml.NewDecoder(f).Decode(&serversI); err != nil {
			slog.Error("error decoding the servers.yml file", "error", err.Error())
			f.Close()
			return err
		}
		f.Close()

		for k, v := range serversI {
			config.UpdateServer(k, v)
		}
		err = config.WriteServerConfig()
		if err == nil {
			err = os.Remove(serverFile)
			if err != nil {
				slog.Error("error removing the servers.yml file", "error", err.Error())
			}
			return nil
		}
		return err
	}
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func migrateConfigFiles() error {

	err := migrateConfigFile()
	if err != nil {
		return err
	}

	err = migrateNodeFile()
	if err != nil {
		return err
	}
	err = migrateServerFile()
	if err != nil {
		return err
	}

	return nil
}

// InitConfig reads in config file and ENV variables if set.
func InitConfig(viper *viper.Viper) {
	// Before the first read: a missing Program Files netclient.json is created
	// empty, which would hide the legacy Program Files (x86) host.
	if err := config.CopyWindowsLegacyState(); err != nil {
		logger.Log(0, "failed to copy legacy windows config:", err.Error())
	}
	config.CheckUID()
	daemon.RemoveAllLockFiles()
	err := migrateConfigFiles()
	if err != nil {
		logger.FatalLog("config migration from yml to json failed, restart and try again later", err.Error())
	}
	_, err = config.ReadNetclientConfig()
	if err != nil {
		logger.FatalLog("config is unreadable, fix it before proceeding", err.Error())
	}

	if config.Netclient().Interface != "" {
		ncutils.SetInterfaceName(config.Netclient().Interface)
	}
	setupLogging(viper)
	readNodeAndServerConfig()
	config.SetServerCtx()
	checkConfig()
	//check netclient dirs exist
	if _, err := os.Stat(config.GetNetclientPath()); err != nil {
		if os.IsNotExist(err) {
			if err := os.Mkdir(config.GetNetclientPath(), os.ModePerm); err != nil {
				logger.Log(0, "failed to create dirs", err.Error())
			}
			if err := os.Chmod(config.GetNetclientPath(), 0775); err != nil {
				logger.Log(0, "failed to update permissions of netclient config dir", err.Error())
			}
		} else {
			logger.FatalLog("could not create /etc/netclient dir" + err.Error())
		}
	}
}

func readNodeAndServerConfig() {
	if err := config.ReadNodeConfig(); err != nil && !os.IsNotExist(err) {
		logger.FatalLog("cannot read node configuration", err.Error())
	}
	if err := config.ReadServerConf(); err != nil && !os.IsNotExist(err) {
		logger.FatalLog("cannot read server configuration", err.Error())
	}
}

func setupLogging(flags *viper.Viper) {
	logLevel := &slog.LevelVar{}
	replace := func(groups []string, a slog.Attr) slog.Attr {
		if a.Key == slog.SourceKey {
			a.Value = slog.StringValue(filepath.Base(a.Value.String()))
		}
		return a
	}

	// Detect if OS is windows to push slog on Stdout instead of Stderr
	if ncutils.IsWindows() {
		logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{AddSource: true, ReplaceAttr: replace, Level: logLevel}))
		slog.SetDefault(logger)
	} else {
		logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{AddSource: true, ReplaceAttr: replace, Level: logLevel}))
		slog.SetDefault(logger)
	}

	verbosity := flags.GetInt("verbosity")
	if verbosity > config.Netclient().Verbosity {
		config.Netclient().Verbosity = verbosity
	}
	switch config.Netclient().Verbosity {
	case 4:
		logLevel.Set(slog.LevelDebug)
	case 3:
		logLevel.Set(slog.LevelInfo)
	case 2:
		logLevel.Set(slog.LevelWarn)
	default:
		logLevel.Set(slog.LevelError)
	}
}

// checkConfig - verifies and updates configuration settings
func checkConfig() {
	fail := false
	saveRequired := false
	skipServerValidation := isUninstallCommand()
	sysInfo := logic.GetOSInfo()
	netclient := config.Netclient()
	if netclient.OS != sysInfo.OS {
		logger.Log(0, "setting OS")
		netclient.OS = sysInfo.OS
		saveRequired = true
	}
	if netclient.OSFamily != sysInfo.OSFamily {
		netclient.OSFamily = sysInfo.OSFamily
		saveRequired = true
	}
	if netclient.OSVersion != sysInfo.OSVersion {
		netclient.OSVersion = sysInfo.OSVersion
		saveRequired = true
	}
	if netclient.KernelVersion != sysInfo.KernelVersion {
		netclient.KernelVersion = sysInfo.KernelVersion
		saveRequired = true
	}
	slog.Info("OS is", "os", netclient.OS)
	if netclient.OS == "linux" {
		initType := daemon.GetInitType()
		slog.Debug("init type is", "type", initType.String(), "old type", netclient.InitType.String())
		if netclient.InitType != initType {
			slog.Info("setting init type", "type", initType.String())
			netclient.InitType = initType
			saveRequired = true
		}
	}

	if netclient.Version != config.Version {
		logger.Log(0, "setting version")
		netclient.Version = config.Version
		saveRequired = true
	}
	netclient.IPForwarding = true
	if netclient.ID == uuid.Nil {
		logger.Log(0, "setting netclient hostid")
		netclient.ID = uuid.New()
		netclient.HostPass = ncutils.RandomString(32)
		saveRequired = true
	}
	if netclient.Name == "" {
		logger.Log(0, "setting name")
		netclient.Name, _ = os.Hostname()
		//make sure hostname is suitable
		netclient.Name = config.FormatName(netclient.Name)
		saveRequired = true
	}
	// Skip geo while exit routing is up — GetGeoInfo would report the exit node.
	if !wireguard.IGWRoutingActive() &&
		(netclient.Location == "" || netclient.CountryCode == "") {
		geoInfo, err := utils.GetGeoInfo()
		if err == nil {
			if netclient.Location != geoInfo.Location {
				logger.Log(0, "setting location")
				netclient.Location = geoInfo.Location
				saveRequired = true
			}
			if netclient.CountryCode != geoInfo.CountryCode {
				logger.Log(0, "setting country code")
				netclient.CountryCode = geoInfo.CountryCode
				saveRequired = true
			}
		}
	}

	if netclient.MacAddress == nil || netclient.MacAddress.String() == "" {
		logger.Log(0, "setting macAddress")
		mac, err := ncutils.GetMacAddr()
		if err != nil {
			logger.FatalLog("failed to set macaddress", err.Error())
		}
		netclient.MacAddress = mac[0]
		if runtime.GOOS == "darwin" && netclient.MacAddress.String() == "ac:de:48:00:11:22" {
			if len(mac) > 1 {
				netclient.MacAddress = mac[1]
			} else {
				netclient.MacAddress = ncutils.RandomMacAddress()
			}
		}
		saveRequired = true
	}
	if (netclient.PrivateKey == wgtypes.Key{}) {
		logger.Log(0, "setting wireguard keys")
		var err error
		netclient.PrivateKey, err = wgtypes.GeneratePrivateKey()
		if err != nil {
			logger.FatalLog("failed to generate wg key", err.Error())
		}
		netclient.PublicKey = schema.WgKey{
			Key: netclient.PrivateKey.PublicKey(),
		}
		saveRequired = true
	}
	if netclient.Interface == "" {
		logger.Log(0, "setting wireguard interface")
		netclient.Interface = ncutils.GetInterfaceName()
		saveRequired = true
	}
	if netclient.ListenPort == 0 {
		logger.Log(0, "setting listenport")
		port, err := ncutils.GetFreePort(config.DefaultListenPort, netclient.ListenPort, true)
		if err != nil {
			logger.Log(0, "error getting free port", err.Error())
		} else {
			netclient.ListenPort = port
			saveRequired = true
		}
	}
	if netclient.MTU == 0 {
		logger.Log(0, "setting MTU")
		netclient.MTU = config.DefaultMTU
	}

	if len(netclient.TrafficKeyPrivate) == 0 {
		logger.Log(0, "setting traffic keys")
		pub, priv, err := box.GenerateKey(rand.Reader)
		if err != nil {
			logger.FatalLog("error generating traffic keys", err.Error())
		}
		bytes, err := ncutils.ConvertKeyToBytes(priv)
		if err != nil {
			logger.FatalLog("error generating traffic keys", err.Error())
		}
		netclient.TrafficKeyPrivate = bytes
		bytes, err = ncutils.ConvertKeyToBytes(pub)
		if err != nil {
			logger.FatalLog("error generating traffic keys", err.Error())
		}
		netclient.TrafficKeyPublic = bytes
		saveRequired = true
	}
	// check for nftables present if on Linux
	if config.FirewallHasChanged() {
		saveRequired = true
		config.SetFirewall()
	}
	if posture.ApplyIdentityIfChanged(&netclient.Host) {
		saveRequired = true
	}
	if saveRequired {
		logger.Log(3, "saving netclient configuration")
		if err := config.WriteNetclientConfig(); err != nil {
			logger.FatalLog("could not save netclient config " + err.Error())
		}
	}
	readNodeAndServerConfig()
	if config.CurrServer != "" && !skipServerValidation {
		server := config.GetServer(config.CurrServer)
		if server == nil {
			fail = true
			logger.Log(0, "configuration for", config.CurrServer, "is missing")
		} else if server.MQID != uuid.Nil && server.MQID != netclient.ID {
			// The broker identity is the host id. A leftover server record from
			// another host (or a regenerated host id) can never authenticate, and
			// failing here blocks install and every later command. Drop the
			// enrollment and keep the server address so the host can register again.
			logger.Log(0, server.Name, "is misconfigured: MQID does not match host id; clearing enrollment")
			clearMismatchedServer(server.Name)
		}
	}

	if fail {
		logger.FatalLog("configuration is invalid, fix before proceeding")
	}
}

// clearMismatchedServer removes an enrollment whose broker id is not this host.
// Desktop demotes to a Settings partial; headless deletes the server entry.
func clearMismatchedServer(server string) {
	for name, node := range config.GetNodes() {
		if node.Server == server {
			config.DeleteNode(name)
		}
	}
	if err := config.WriteNodeConfig(); err != nil {
		logger.Log(0, "failed to write node config after clearing", server, err.Error())
	}
	functions.DisposeServerEnrollment(server)
}

// isUninstallCommand reports whether the CLI was invoked as `netclient uninstall`.
func isUninstallCommand() bool {
	return matchedRootCommand("uninstall")
}

// isReadOnlyInfoCommand reports version / build-info (and alias "info").
func isReadOnlyInfoCommand() bool {
	return matchedRootCommand("version", "build-info")
}

func matchedRootCommand(names ...string) bool {
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[n] = struct{}{}
	}
	cmd, _, err := rootCmd.Find(os.Args[1:])
	if err != nil {
		for _, arg := range os.Args[1:] {
			if _, ok := want[arg]; ok {
				return true
			}
			// "info" is an alias of build-info.
			if arg == "info" {
				if _, ok := want["build-info"]; ok {
					return true
				}
			}
			if !strings.HasPrefix(arg, "-") {
				break
			}
		}
		return false
	}
	if cmd == nil {
		return false
	}
	_, ok := want[cmd.Name()]
	return ok
}
