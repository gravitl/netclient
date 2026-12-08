package nmclient

import (
	"net"
	"time"

	externalip "github.com/glendc/go-external-ip"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/stun"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

// DetectPublicIP refreshes underlay public IPv4/IPv6 via STUN (ephemeral UDP
// port) with an HTTP fallback, applies changes to host config, and publishes
// an UpdateHost when the endpoint changed.
//
// Safe for mobile: no WireGuard iface / listen-port binding. Skip when the
// host endpoint is static or the only connected node is relayed.
//
// Intended as agent.Options.DetectPublicIP.
func DetectPublicIP() (ipv4, ipv6 net.IP) {
	host := config.Netclient()
	if host == nil {
		return nil, nil
	}
	if host.IsStatic {
		return config.HostPublicIP, config.HostPublicIP6
	}
	if isRelayedOnSingleNetwork() {
		slog.Debug("nmclient: skip public IP detect; host relayed on single network")
		return config.HostPublicIP, config.HostPublicIP6
	}

	ensureStunServers()

	ip4 := holePunchFamily(4)
	ip6 := holePunchFamily(6)
	if ip4 == nil && ip6 == nil {
		return config.HostPublicIP, config.HostPublicIP6
	}

	changed := applyDetectedPublicIPs(ip4, ip6)
	if changed {
		if err := publishEndpointHostUpdate(); err != nil {
			slog.Warn("nmclient: publish host after public IP change", "error", err)
		} else {
			slog.Info("nmclient: published host update after public IP change",
				"ipv4", config.HostPublicIP, "ipv6", config.HostPublicIP6)
		}
	}
	return config.HostPublicIP, config.HostPublicIP6
}

// GetPublicIP queries HTTP sources for the host's public address of the given
// IP family (4 or 6). Portable helper shared by desktop and mobile.
func GetPublicIP(proto uint) (net.IP, error) {
	consensus := externalip.NewConsensus(&externalip.ConsensusConfig{
		Timeout: 10 * time.Second,
	}, nil)
	consensus.AddVoter(externalip.NewHTTPSource("https://icanhazip.com/"), 3)
	consensus.AddVoter(externalip.NewHTTPSource("https://ifconfig.me/ip"), 3)
	consensus.AddVoter(externalip.NewHTTPSource("https://myexternalip.com/raw"), 3)
	consensus.UseIPProtocol(proto)
	return consensus.ExternalIP()
}

func ensureStunServers() {
	server := config.GetServer(config.CurrServer)
	if server != nil && server.Stun && server.StunServers != "" {
		stun.LoadStunServers(server.StunServers)
		return
	}
	stun.SetDefaultStunServers()
}

func holePunchFamily(proto int) net.IP {
	server := config.GetServer(config.CurrServer)
	stunEnabled := server == nil || server.Stun

	// Connectivity probe: if HTTP public-IP lookup fails, underlay is likely
	// offline for this family — skip STUN noise.
	if _, err := GetPublicIP(uint(proto)); err != nil {
		return nil
	}

	var pubIP net.IP
	if stunEnabled {
		// port 0 = ephemeral; do not bind the WireGuard listen port on mobile.
		pubIP, _, _ = stun.HolePunch(0, proto)
	}
	if pubIP == nil || pubIP.IsUnspecified() {
		fallback, err := GetPublicIP(uint(proto))
		if err != nil {
			slog.Debug("nmclient: public IP HTTP fallback failed", "proto", proto, "error", err)
			return nil
		}
		pubIP = fallback
	}
	return publicIPForProto(pubIP, proto)
}

func publicIPForProto(ip net.IP, proto int) net.IP {
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	if proto == 4 {
		return ip.To4()
	}
	if ip.To4() != nil {
		return nil
	}
	return ip
}

func applyDetectedPublicIPs(ip4, ip6 net.IP) (changed bool) {
	host := config.Netclient()
	if host == nil || host.IsStatic {
		return false
	}

	if ip4 != nil && ip4.To4() != nil && !ip4.IsUnspecified() && !config.HostPublicIP.Equal(ip4) {
		slog.Info("nmclient: public IPv4 changed", "from", config.HostPublicIP, "to", ip4)
		config.HostPublicIP = ip4
		host.EndpointIP = ip4
		changed = true
	} else if ip4 == nil && config.HostPublicIP != nil {
		// Keep last known IPv4 when this tick failed; do not clear aggressively
		// on transient STUN/HTTP blips.
	}

	if ip6 != nil && ip6.To4() == nil && !ip6.IsUnspecified() && !config.HostPublicIP6.Equal(ip6) {
		slog.Info("nmclient: public IPv6 changed", "from", config.HostPublicIP6, "to", ip6)
		config.HostPublicIP6 = ip6
		host.EndpointIPv6 = ip6
		changed = true
	}

	if !changed {
		return false
	}

	// Refresh local interface list alongside endpoint publish (best-effort).
	if ifaces, err := ncutils.GetInterfaces(); err == nil && ifaces != nil {
		host.Interfaces = ifaces
	}
	config.UpdateNetclient(*host)
	if err := config.WriteNetclientConfig(); err != nil {
		slog.Warn("nmclient: write config after public IP change", "error", err)
	}
	return true
}

func publishEndpointHostUpdate() error {
	return PublishHostUpdate(models.HostUpdate{Action: models.UpdateHost})
}

func isRelayedOnSingleNetwork() bool {
	active := config.GetConnectedNodes()
	return len(active) == 1 && active[0].IsRelayed && active[0].RelayedBy != ""
}
