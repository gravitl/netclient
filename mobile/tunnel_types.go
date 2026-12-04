package mobile

// TunnelConfig is the platform-independent VPN configuration the native layer
// applies via Android VpnService or iOS NEPacketTunnelProvider.
//
// Multiple Netmaker networks are aggregated into a single tunnel: interface
// addresses and peer AllowedIPs are the union of all connected networks.
type TunnelConfig struct {
	PrivateKey string
	ListenPort int
	MTU        int
	Addresses  *StringList
	Peers      *PeerList
	DNS        *DNSConfig
}

// DNSConfig holds DNS settings for the VPN tunnel.
type DNSConfig struct {
	Nameservers   *StringList
	SearchDomains *StringList
}

// TunnelPeer is one WireGuard peer in the aggregated tunnel.
type TunnelPeer struct {
	PublicKey           string
	Endpoint            string
	AllowedIPs          *StringList
	PersistentKeepalive int
}

// PeerList is a gomobile-friendly list of tunnel peers.
type PeerList struct {
	items []*TunnelPeer
}

// Len returns the peer count.
func (l *PeerList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.items)
}

// Get returns the peer at index i.
func (l *PeerList) Get(i int) *TunnelPeer {
	if l == nil || i < 0 || i >= len(l.items) {
		return nil
	}
	return l.items[i]
}

// StringList is a gomobile-friendly string slice.
type StringList struct {
	items []string
}

// NewStringList creates an empty StringList.
func NewStringList() *StringList {
	return &StringList{items: make([]string, 0)}
}

// Len returns the number of strings.
func (l *StringList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.items)
}

// Get returns the string at index i.
func (l *StringList) Get(i int) string {
	if l == nil || i < 0 || i >= len(l.items) {
		return ""
	}
	return l.items[i]
}

// Add appends a string.
func (l *StringList) Add(s string) {
	if l == nil {
		return
	}
	l.items = append(l.items, s)
}

// TunnelListener receives SDK events for the native VPN layer.
type TunnelListener interface {
	OnTunnelConfigUpdated(cfg *TunnelConfig)
	OnStatusChanged(status *Status)
	OnError(code int, message string)
}
