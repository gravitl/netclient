package appproxy

import (
	"context"
	"net"
	"net/netip"
)

// overlayNet dials and listens on a node's overlay addresses.
type overlayNet struct {
	local4 net.IP
	local6 net.IP
}

func (o overlayNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{}
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() != nil && o.local4 != nil && (network == "tcp" || network == "tcp4" || network == "udp" || network == "udp4") {
				if network == "udp" || network == "udp4" {
					d.LocalAddr = &net.UDPAddr{IP: o.local4}
				} else {
					d.LocalAddr = &net.TCPAddr{IP: o.local4}
				}
			} else if ip.To4() == nil && o.local6 != nil {
				if network == "udp" || network == "udp6" {
					d.LocalAddr = &net.UDPAddr{IP: o.local6}
				} else {
					d.LocalAddr = &net.TCPAddr{IP: o.local6}
				}
			}
		}
	}
	return d.DialContext(ctx, network, address)
}

func (o overlayNet) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, network, address)
}

func (o overlayNet) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, address)
}

type hostResolver struct{}

func (hostResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

type hostDestDialer struct{}

func (hostDestDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}
