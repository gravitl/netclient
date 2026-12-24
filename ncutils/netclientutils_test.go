package ncutils

import (
	"net"
	"testing"
)

func TestRadomMacAddress(t *testing.T) {
	mac := RandomMacAddress()
	if mac.String() == "" {
		t.Error("empty mac Address")
	}
}

func TestHasUplinkAddr(t *testing.T) {
	t.Setenv("NETCLIENT_EXCLUDE_INTERFACES", "")
	const running = net.FlagUp | net.FlagRunning
	tests := []struct {
		name, iface string
		flags       net.Flags
		cidr        string // "" fails to read the addresses
		proto       int
		want        bool
	}{
		{"public IPv6", "eth0", running, "2001:db8::1/64", 6, true},
		{"IPv4 behind NAT", "eth0", running, "192.168.1.5/24", 4, true},
		{"uplink bridge", "vmbr0", running, "192.168.1.5/24", 4, true},
		{"OpenWrt bridge", "br-lan", running, "2001:db8::1/64", 6, true},
		{"PPPoE", "ppp0", running | net.FlagPointToPoint, "198.51.100.7/32", 4, true},
		{"addresses unreadable", "eth0", running, "", 6, true},
		{"docker addresses unreadable", "docker0", running, "", 6, false},
		{"other family", "eth0", running, "198.51.100.7/24", 6, false},
		{"unique local IPv6", "eth0", running, "fd00::1/64", 6, false},
		{"link-local IPv6", "eth0", running, "fe80::1/64", 6, false},
		{"link-local IPv4", "eth0", running, "169.254.1.1/16", 4, false},
		{"loopback", "lo", running | net.FlagLoopback, "2001:db8::1/64", 6, false},
		{"interface down", "eth0", 0, "2001:db8::1/64", 6, false},
		{"no carrier", "eth0", net.FlagUp, "2001:db8::1/64", 6, false},
		{"netmaker", GetInterfaceName(), running, "2001:db8::1/64", 6, false},
		{"docker network bridge", "br-0123456789ab", running, "172.18.0.1/16", 4, false},
		{"libvirt bridge", "virbr0", running, "192.168.122.1/24", 4, false},
		{"flannel", "flannel.1", running, "10.42.0.0/32", 4, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addrsOf := func(*net.Interface) ([]net.Addr, error) {
				ip, ipNet, err := net.ParseCIDR(tt.cidr)
				if err != nil {
					return nil, err
				}
				return []net.Addr{&net.IPNet{IP: ip, Mask: ipNet.Mask}}, nil
			}
			if got := hasUplinkAddr(tt.proto, []net.Interface{{Name: tt.iface, Flags: tt.flags}}, addrsOf); got != tt.want {
				t.Errorf("hasUplinkAddr(%d) = %v, want %v", tt.proto, got, tt.want)
			}
		})
	}
}
