package pqc

import (
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ActualPeer describes a configured WireGuard peer relationship.
type ActualPeer struct {
	PublicKey      wgtypes.Key
	OverlayIP      net.IP // assigned overlay address for PQ TCP (host/32 or /128)
	AllowedIPs     []net.IPNet
	Endpoint       *net.UDPAddr
	Keepalive      *int // seconds; optional
	HasExternalPSK bool
	EnablePQC      bool // remote host opted into PQ negotiation
	Remove         bool
}

// OverlayFromAllowedIPs picks the peer's own overlay host address from AllowedIPs.
// Prefers the first IPv4 /32 (or IPv6 /128) that is not a wide subnet.
// Returns nil if no suitable host route is present (do not dial arbitrary CIDRs).
func OverlayFromAllowedIPs(allowed []net.IPNet) net.IP {
	var v6 net.IP
	for _, a := range allowed {
		ones, bits := a.Mask.Size()
		if bits == 32 && ones == 32 && a.IP.To4() != nil {
			return a.IP.To4()
		}
		if bits == 128 && ones == 128 && a.IP.To16() != nil && a.IP.To4() == nil && v6 == nil {
			v6 = a.IP
		}
	}
	return v6
}

// IsHostRoute reports whether ipnet is a single-host AllowedIP.
func IsHostRoute(ipnet net.IPNet) bool {
	ones, bits := ipnet.Mask.Size()
	return ones == bits && bits > 0
}

// ResolvePeerByOverlayIP finds the actual WG peer whose assigned overlay IP matches src.
// It does NOT match arbitrary AllowedIPs (egress CIDRs / relayed logical addresses).
func ResolvePeerByOverlayIP(peers []ActualPeer, src net.IP) (ActualPeer, bool) {
	if src == nil {
		return ActualPeer{}, false
	}
	src4 := src.To4()
	for _, p := range peers {
		if p.Remove || p.OverlayIP == nil {
			continue
		}
		if src4 != nil && p.OverlayIP.To4() != nil && src4.Equal(p.OverlayIP.To4()) {
			return p, true
		}
		if src4 == nil && p.OverlayIP.To4() == nil && src.Equal(p.OverlayIP) {
			return p, true
		}
	}
	return ActualPeer{}, false
}

// PeerFromWGConfig builds ActualPeer from a wgtypes.PeerConfig.
func PeerFromWGConfig(p wgtypes.PeerConfig) ActualPeer {
	ap := ActualPeer{
		PublicKey:  p.PublicKey,
		AllowedIPs: append([]net.IPNet{}, p.AllowedIPs...),
		Endpoint:   p.Endpoint,
		Remove:     p.Remove,
	}
	if p.PersistentKeepaliveInterval != nil {
		sec := int(p.PersistentKeepaliveInterval.Seconds())
		ap.Keepalive = &sec
	}
	if p.PresharedKey != nil {
		var zero wgtypes.Key
		if *p.PresharedKey != zero {
			ap.HasExternalPSK = true
		}
	}
	ap.OverlayIP = OverlayFromAllowedIPs(ap.AllowedIPs)
	return ap
}

// ParseOverlayIP parses a string IP.
func ParseOverlayIP(s string) net.IP {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return net.ParseIP(s)
	}
	return ip.AsSlice()
}
