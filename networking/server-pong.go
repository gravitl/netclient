package networking

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/gravitl/netclient/cache"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/pqc"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func InitialiseIfaceMetricsServer(ctx context.Context, wg *sync.WaitGroup) {
	metricPort := 51821
	server := config.GetServer(config.CurrServer)
	if server != nil && server.MetricsPort > 0 {
		metricPort = server.MetricsPort
	}
	wg.Add(1)
	go startIfaceDetection(ctx, wg, metricPort, 4)
	wg.Add(1)
	go startIfaceDetection(ctx, wg, metricPort, 6)
}

// startIfaceDetection - starts server to listen for best endpoints between netclients
func startIfaceDetection(ctx context.Context, wg *sync.WaitGroup, port, protocol int) {
	defer wg.Done()
	tcpAddr, err := net.ResolveTCPAddr("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		logger.Log(0, "failed to resolve iface detection address -", err.Error())
		return
	}
	if protocol == 6 {
		tcpAddr, err = net.ResolveTCPAddr("tcp6", fmt.Sprintf("[::]:%d", port))
		if err != nil {
			logger.Log(0, "failed to resolve iface detection address -", err.Error())
			return
		}
	}
	network := "tcp4"
	if protocol == 6 {
		network = "tcp6"
	}
	l, err := net.ListenTCP(network, tcpAddr)
	if err != nil {
		logger.Log(0, "failed to start iface detection -", err.Error())
		return
	}
	logger.Log(0, "initialized endpoint detection on port", fmt.Sprintf("%d", port))
	go func(ctx context.Context, listener *net.TCPListener) {
		<-ctx.Done()
		logger.Log(0, "closed endpoint detection")
		l.Close()
	}(ctx, l)
	for {
		conn, err := l.Accept()
		if err != nil {
			logger.Log(1, "failed to accept connection", err.Error())
			return
		}
		go handleRequest(conn) // handle connection
	}
}

// handleRequest - handles a custom TCP ping message
// Legacy behaviour: immediately write local WG public key.
// PQ extension: after identity write, optionally accept framed PQ messages.
func handleRequest(c net.Conn) {
	pqc.ServeLegacyThenPQ(c, config.Netclient().PublicKey.String(), 0, func(conn net.Conn, br *bufio.Reader) error {
		m := pqc.GetManager()
		if m == nil {
			fmt.Printf("[pqc] inbound PQ ignored: manager nil remote=%s\n", conn.RemoteAddr())
			return nil
		}
		frame, err := pqc.ReadFrameFrom(br)
		if err != nil {
			fmt.Printf("[pqc] inbound frame read failed remote=%s err=%v\n", conn.RemoteAddr(), err)
			return err
		}
		fmt.Printf("[pqc] inbound PQ frame remote=%s type=%d\n", conn.RemoteAddr(), frame.Type)
		return handlePQFrame(conn, br, frame)
	})
}

func handlePQFrame(conn net.Conn, br *bufio.Reader, first pqc.Frame) error {
	m := pqc.GetManager()
	if m == nil {
		return nil
	}
	localWGPK := config.Netclient().PublicKey.String()
	peers := actualPeersFromHostPeers()
	ifaceAddrs := wireguardIfaceAddrs()

	auth := &pqc.TransportAuth{
		IfaceName:  ncutils.GetInterfaceName(),
		LocalWGPK:  localWGPK,
		Peers:      peers,
		IfaceAddrs: ifaceAddrs,
		LookupIngress: func(remoteIP net.IP) (bool, error) {
			// Fail closed if the WireGuard interface addresses cannot be read.
			la := pqc.ParseHostPortIP(conn.LocalAddr().String())
			if len(ifaceAddrs) == 0 || la == nil || !pqc.LocalAddrIsWG(la, ifaceAddrs) {
				return false, nil
			}
			// Source must resolve to an actual peer overlay IP (cryptokey routing binding).
			_, ok := pqc.ResolvePeerByOverlayIP(peers, remoteIP)
			return ok, nil
		},
	}

	claimedSender := ""
	claimedRecipient := localWGPK
	switch first.Type {
	case pqc.MsgCapabilities:
		caps, err := pqc.DecodeCapabilities(first.Payload)
		if err != nil || caps.LocalWGPK == "" {
			return fmt.Errorf("pqc: missing or invalid claimed sender")
		}
		claimedSender = caps.LocalWGPK
	case pqc.MsgExchangeInit:
		initMsg, err := pqc.DecodeExchangeInit(first.Payload)
		if err != nil || initMsg.InitiatorWGPK == "" {
			return fmt.Errorf("pqc: missing or invalid claimed sender")
		}
		claimedSender = initMsg.InitiatorWGPK
		claimedRecipient = initMsg.ResponderWGPK
	case pqc.MsgStatus:
		st, err := pqc.DecodeStatus(first.Payload)
		if err != nil || st.LocalWGPK == "" {
			return fmt.Errorf("pqc: missing or invalid claimed sender")
		}
		claimedSender = st.LocalWGPK
	default:
		return fmt.Errorf("pqc: unsupported inbound frame type %d", first.Type)
	}

	peer, err := auth.AuthorizeInbound(conn.RemoteAddr(), claimedSender, claimedRecipient)
	if err != nil {
		slog.Warn("[pqc] inbound rejected",
			"remote", conn.RemoteAddr().String(),
			"claimed_sender", claimedSender,
			"err", err)
		return err
	}
	slog.Info("[pqc] inbound authorized",
		"remote", conn.RemoteAddr().String(),
		"peer", peer.PublicKey.String())
	if first.Type != pqc.MsgStatus && !m.HasInstalledPSK(peer.PublicKey.String()) {
		return fmt.Errorf("pqc: tunnel AKE requires an installed PSK")
	}

	pqConn := pqc.NewAcceptedConn(conn, br, localWGPK, peer.PublicKey.String())
	if err := m.HandleResponderSession(pqConn, first, peer); err != nil {
		slog.Warn("[pqc] responder session failed", "peer", peer.PublicKey.String(), "err", err)
		return err
	}
	slog.Info("[pqc] responder session complete", "peer", peer.PublicKey.String())
	return nil
}

func actualPeersFromHostPeers() []pqc.ActualPeer {
	var out []pqc.ActualPeer
	for _, p := range config.Netclient().HostPeers {
		out = append(out, pqc.PeerFromWGConfig(p))
	}
	return out
}

func wireguardIfaceAddrs() []net.IP {
	ifaceName := ncutils.GetInterfaceName()
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	var ips []net.IP
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			ips = append(ips, v.IP)
		case *net.IPAddr:
			ips = append(ips, v.IP)
		}
	}
	return ips
}

func storeNewPeerIface(peerPubKey string, endpoint *net.UDPAddr) error {
	if wireguard.ShouldSkipEndpointDetection(peerPubKey) {
		logger.Log(0, "skipping endpoint detection for exit/tcp-relay peer", peerPubKey)
		return nil
	}
	if endpoint != nil && wireguard.IsMeshRoutedEndpointIP(endpoint.IP, wireguard.HostPeerAllowedIPs()) {
		logger.Log(0, "skipping detected endpoint inside egress/allowed CIDR",
			endpoint.String(), "peer", peerPubKey)
		return nil
	}
	newIfaceValue := cache.EndpointCacheValue{ // make new entry to replace old and apply to WG peer
		Endpoint: endpoint,
	}
	err := SetPeerEndpoint(peerPubKey, newIfaceValue)
	if err != nil {
		return err
	}
	cache.EndpointCache.Store(peerPubKey, newIfaceValue)

	return nil
}

func SetPeerEndpoint(peerPubKey string, value cache.EndpointCacheValue) error {
	if wireguard.ShouldSkipEndpointDetection(peerPubKey) {
		logger.Log(0, "skipping endpoint detection for exit/tcp-relay peer", peerPubKey)
		return nil
	}

	currentServerPeers := config.Netclient().HostPeers
	for i := range currentServerPeers {
		currPeer := currentServerPeers[i]
		if !currPeer.Remove && currPeer.PublicKey.String() == peerPubKey { // filter for current peer to overwrite endpoint
			logger.Log(0, "determined new endpoint for peer", currPeer.PublicKey.String(), "-", value.Endpoint.String())
			return wireguard.UpdatePeer(&wgtypes.PeerConfig{
				PublicKey:                   currPeer.PublicKey,
				Endpoint:                    value.Endpoint,
				AllowedIPs:                  currPeer.AllowedIPs,
				PersistentKeepaliveInterval: currPeer.PersistentKeepaliveInterval,
				ReplaceAllowedIPs:           true,
				UpdateOnly:                  true,
			})
		}

	}
	return fmt.Errorf("no peer found")
}
