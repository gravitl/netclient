package pqc

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// TransportAuth validates that a PQ TCP connection is bound to an authorized
// WireGuard peer relationship via cryptokey-routing style overlay resolution.
type TransportAuth struct {
	IfaceName     string
	LocalWGPK     string
	Peers         []ActualPeer
	IfaceAddrs    []net.IP // addresses assigned to the WireGuard interface
	LookupIngress func(remoteIP net.IP) (viaWG bool, err error)
}

// AuthorizeInbound verifies a PQ request arriving on the metrics server.
// remoteAddr is the TCP remote address; claimedSender is the WG pubkey in the message.
func (a *TransportAuth) AuthorizeInbound(remoteAddr net.Addr, claimedSender, claimedRecipient string) (ActualPeer, error) {
	if a == nil {
		return ActualPeer{}, errors.New("pqc: nil transport auth")
	}
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		host = remoteAddr.String()
	}
	src := net.ParseIP(host)
	if src == nil {
		return ActualPeer{}, fmt.Errorf("pqc: cannot parse remote ip %q", host)
	}

	// Require traffic to land on a WireGuard interface address when local addr is available.
	// Callers should pass connections accepted on the metrics listener and verify
	// the local side is a WG address when possible.
	if a.LookupIngress != nil {
		via, err := a.LookupIngress(src)
		if err != nil {
			return ActualPeer{}, err
		}
		if !via {
			return ActualPeer{}, errors.New("pqc: connection not via wireguard ingress")
		}
	}

	peer, ok := ResolvePeerByOverlayIP(a.Peers, src)
	if !ok {
		return ActualPeer{}, errors.New("pqc: source overlay ip not bound to actual peer")
	}
	if claimedSender == "" {
		return ActualPeer{}, errors.New("pqc: missing claimed sender pubkey")
	}
	if claimedSender != peer.PublicKey.String() {
		return ActualPeer{}, errors.New("pqc: claimed sender pubkey mismatch")
	}
	if claimedRecipient != "" && claimedRecipient != a.LocalWGPK {
		return ActualPeer{}, errors.New("pqc: claimed recipient mismatch")
	}
	return peer, nil
}

// AuthorizeOutboundDialTarget ensures we dial the peer's assigned overlay IP only.
func (a *TransportAuth) AuthorizeOutboundDialTarget(peerPubKey string, dialIP net.IP) error {
	for _, p := range a.Peers {
		if p.PublicKey.String() != peerPubKey {
			continue
		}
		if p.OverlayIP == nil {
			return errors.New("pqc: peer has no assigned overlay ip")
		}
		if dialIP == nil || !ipsEqual(dialIP, p.OverlayIP) {
			return fmt.Errorf("pqc: dial ip %v is not peer overlay %v", dialIP, p.OverlayIP)
		}
		return nil
	}
	return errors.New("pqc: peer not in actual peer set")
}

func ipsEqual(a, b net.IP) bool {
	if a == nil || b == nil {
		return false
	}
	a4, b4 := a.To4(), b.To4()
	if a4 != nil && b4 != nil {
		return a4.Equal(b4)
	}
	return a.Equal(b)
}

// LocalAddrIsWG reports whether localIP is one of the WireGuard interface addresses.
func LocalAddrIsWG(localIP net.IP, ifaceAddrs []net.IP) bool {
	for _, a := range ifaceAddrs {
		if ipsEqual(localIP, a) {
			return true
		}
	}
	return false
}

// ParseHostPortIP extracts IP from host:port or raw IP.
func ParseHostPortIP(addr string) net.IP {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return net.ParseIP(host)
}
