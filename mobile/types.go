package mobile

// Network describes one Netmaker network visible to the device.
type Network struct {
	Name      string
	Connected bool
	Server    string
	NodeID    string
	Address   string
	Address6  string
}

// NetworkList is a gomobile-friendly list of networks.
type NetworkList struct {
	items []*Network
}

// Len returns the number of networks.
func (l *NetworkList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.items)
}

// Get returns the network at index i.
func (l *NetworkList) Get(i int) *Network {
	if l == nil || i < 0 || i >= len(l.items) {
		return nil
	}
	return l.items[i]
}

// Status is a snapshot of SDK / VPN-related state.
type Status struct {
	Initialized       bool
	Enrolled          bool
	HasSession        bool
	Server            string
	ConnectedNetworks int
	PeerCount         int
	Message           string
}

// Error codes delivered via TunnelListener.OnError.
const (
	ErrCodeNone = iota
	ErrCodeNotInitialized
	ErrCodeNotEnrolled
	ErrCodeNetwork
	ErrCodeConfig
	ErrCodeInternal
)
