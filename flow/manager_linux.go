//go:build linux

package flow

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/dns/querycache"
	"github.com/gravitl/netclient/flow/tracker"
	pbflow "github.com/gravitl/netmaker/grpc/flow"
	grpcoptions "github.com/gravitl/netmaker/grpc/options"
	"github.com/gravitl/netmaker/models"
	ct "github.com/ti-mo/conntrack"
)

const RefreshDuration = 10 * time.Minute

type Manager struct {
	participantIdentifiers map[string]models.PeerIdentity
	lifecycle              sync.Mutex
	stop                   func() error
	mu                     sync.RWMutex
}

var manager *Manager

func init() {
	manager = &Manager{}
}

func GetManager() *Manager {
	return manager
}

func (m *Manager) Start(participantIdentifiers map[string]models.PeerIdentity) (err error) {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()

	m.mu.Lock()
	m.participantIdentifiers = participantIdentifiers
	m.mu.Unlock()

	if m.stop == nil {
		slog.Info("[flow] starting flow manager")
		defer func() {
			if err != nil {
				slog.Debug("[flow] error starting flow manager: " + err.Error())
			}
		}()

		server := config.GetServer(config.CurrServer)
		if server == nil {
			return errors.New("[flow] no current server")
		}
		flowClient := pbflow.NewGrpcClient(server.GRPC, grpcoptions.WithTLS(&tls.Config{}))
		if err := flowClient.Start(); err != nil {
			return errors.Join(err, flowClient.Stop())
		}

		flowTracker, err := tracker.New(
			func(f func(node *models.CommonNode) bool) {
				for _, node := range config.GetNodes() {
					if node.Server == config.CurrServer {
						if !f(&node.CommonNode) {
							return
						}
					}
				}
			},
			func(flow *ct.Flow) bool {
				// filter out dns packet events.
				if flow.TupleOrig.Proto.Protocol == 17 &&
					(flow.TupleOrig.Proto.SourcePort == 53 ||
						flow.TupleOrig.Proto.DestinationPort == 53) {
					return true
				}

				// filter out icmp packet events.
				if flow.TupleOrig.Proto.Protocol == 1 || flow.TupleOrig.Proto.Protocol == 58 {
					return true
				}

				// filter out metrics events.
				if flow.TupleOrig.Proto.Protocol == 6 &&
					(flow.TupleOrig.Proto.SourcePort == uint16(config.GetServer(config.CurrServer).MetricsPort) ||
						flow.TupleOrig.Proto.DestinationPort == uint16(config.GetServer(config.CurrServer).MetricsPort)) {
					return true
				}

				// filter out wireguard events.
				if flow.TupleOrig.Proto.Protocol == 17 &&
					flow.TupleOrig.Proto.DestinationPort == uint16(config.Netclient().ListenPort) {
					return true
				}

				return false
			},
			func(addr netip.Addr, startTime time.Time) *pbflow.FlowParticipant {
				ip := addr.String()
				ipCidr := netip.PrefixFrom(addr, addr.BitLen()).String()

				m.mu.RLock()
				identity, found := m.participantIdentifiers[ipCidr]
				if !found {
					for addr := range m.participantIdentifiers {
						if addr == "0.0.0.0/0" || addr == "::/0" {
							continue
						}

						_, cidr, err := net.ParseCIDR(addr)
						if err != nil {
							continue
						}

						if cidr.Contains(net.ParseIP(ip)) {
							identity, found = m.participantIdentifiers[addr]
							break
						}
					}
				}
				m.mu.RUnlock()
				if !found {
					domain := querycache.GetManager().Lookup(ip, startTime)
					return &pbflow.FlowParticipant{
						Ip:   ip,
						Type: pbflow.ParticipantType_PARTICIPANT_EXTERNAL,
						Id:   domain,
						Name: domain,
					}
				}

				participantType := pbflow.ParticipantType_PARTICIPANT_UNSPECIFIED
				switch identity.Type {
				case models.PeerType_Node:
					participantType = pbflow.ParticipantType_PARTICIPANT_NODE
				case models.PeerType_User:
					participantType = pbflow.ParticipantType_PARTICIPANT_USER
				case models.PeerType_WireGuard:
					participantType = pbflow.ParticipantType_PARTICIPANT_EXTCLIENT
				case models.PeerType_EgressRoute:
					participantType = pbflow.ParticipantType_PARTICIPANT_EGRESS_ROUTE
				}

				return &pbflow.FlowParticipant{
					Ip:   ip,
					Type: participantType,
					Id:   identity.ID,
					Name: identity.Name,
				}
			},
			flowClient,
		)
		if err != nil {
			return errors.Join(err, flowClient.Stop())
		}
		if err := flowTracker.TrackConnections(); err != nil {
			return errors.Join(err, flowTracker.Close(), flowClient.Stop())
		}

		querycache.GetManager().Enable()
		m.stop = func() error {
			querycache.GetManager().Disable()
			return errors.Join(flowTracker.Close(), flowClient.Stop())
		}
	}
	return nil
}

func (m *Manager) Stop() error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	if m.stop == nil {
		return nil
	}
	slog.Debug("[flow] stopping flow manager")
	err := m.stop()
	m.stop = nil
	if err != nil {
		slog.Debug("[flow] error stopping flow manager: " + err.Error())
	}
	return err
}
