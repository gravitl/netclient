package mobile

import (
	"fmt"
	"net"
	"sort"

	"github.com/gravitl/netclient/config"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// GetTunnelConfig builds the aggregated VPN config for all connected networks.
func (c *Client) GetTunnelConfig() *TunnelConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireInit(); err != nil {
		return &TunnelConfig{}
	}
	return c.tunnelConfigLocked()
}

func (c *Client) tunnelConfigLocked() *TunnelConfig {
	cfg := &TunnelConfig{
		Addresses: NewStringList(),
		Peers:     &PeerList{items: make([]*TunnelPeer, 0)},
		DNS: &DNSConfig{
			Nameservers:   NewStringList(),
			SearchDomains: NewStringList(),
		},
		MTU: config.DefaultMTU,
	}
	host := config.Netclient()
	if host == nil {
		return cfg
	}
	cfg.PrivateKey = host.PrivateKey.String()
	cfg.ListenPort = host.ListenPort
	if host.MTU > 0 {
		cfg.MTU = host.MTU
	}

	nodes := config.GetNodes()
	anyConnected := false
	addrs := make([]string, 0)
	for _, node := range nodes {
		if !node.Connected {
			continue
		}
		anyConnected = true
		if node.Address.IP != nil {
			addrs = append(addrs, formatAddr(node.Address.IP, node.Address.Mask))
		}
		if node.Address6.IP != nil {
			addrs = append(addrs, formatAddr(node.Address6.IP, node.Address6.Mask))
		}
	}
	sort.Strings(addrs)
	for _, a := range addrs {
		cfg.Addresses.Add(a)
	}

	if anyConnected {
		for _, peer := range cleanPeers(host.HostPeers) {
			cfg.Peers.items = append(cfg.Peers.items, peerFromWG(peer))
		}
	}

	if srv := config.GetServer(config.CurrServer); srv != nil {
		for _, ns := range srv.DnsNameservers {
			for _, ip := range ns.IPs {
				if ip != "" {
					cfg.DNS.Nameservers.Add(ip)
				}
			}
			if ns.IsSearchDomain && ns.MatchDomain != "" {
				cfg.DNS.SearchDomains.Add(ns.MatchDomain)
			}
		}
	}
	return cfg
}

func formatAddr(ip net.IP, mask net.IPMask) string {
	ones, bits := mask.Size()
	if bits == 0 {
		if ip.To4() != nil {
			return ip.String() + "/32"
		}
		return ip.String() + "/128"
	}
	return fmt.Sprintf("%s/%d", ip.String(), ones)
}

func peerFromWG(p wgtypes.PeerConfig) *TunnelPeer {
	tp := &TunnelPeer{
		PublicKey:  p.PublicKey.String(),
		AllowedIPs: NewStringList(),
	}
	if p.Endpoint != nil {
		tp.Endpoint = p.Endpoint.String()
	}
	if p.PersistentKeepaliveInterval != nil {
		tp.PersistentKeepalive = int(p.PersistentKeepaliveInterval.Seconds())
	}
	// Mobile NAT: ensure keepalive so handshakes stay open without inbound traffic.
	if tp.PersistentKeepalive <= 0 {
		tp.PersistentKeepalive = 25
	}
	for _, ipnet := range p.AllowedIPs {
		tp.AllowedIPs.Add(ipnet.String())
	}
	return tp
}

func cleanPeers(peers []wgtypes.PeerConfig) []wgtypes.PeerConfig {
	out := make([]wgtypes.PeerConfig, 0, len(peers))
	seen := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		k := p.PublicKey.String()
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, p)
	}
	return out
}
