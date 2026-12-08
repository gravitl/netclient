package functions

import (
	"context"

	"github.com/gravitl/netclient/agent"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"golang.org/x/exp/slog"
)

// portableAgent runs shared fallback pull alongside the daemon MQTT client.
// Check-in/STUN/metrics remain in Checkin until DetectPublicIP is injected.
var portableAgent agent.Runtime

type daemonAgentHandler struct{}

func (daemonAgentHandler) OnPeerUpdate(nmclient.PeerUpdateResult) {}

func (daemonAgentHandler) OnSessionEnded(reason string) {
	slog.Info("agent: session ended (portable MQTT)", "reason", reason)
}

func (daemonAgentHandler) OnError(message string) {
	slog.Warn("agent: error", "error", message)
}

func (daemonAgentHandler) OnPullApplied(pull models.HostPull, result nmclient.ApplyPullResult) {
	mqFallbackPull(pull, result.ResetInterface, result.ReplacePeers)
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return
	}
	slog.Info("re-attempt mqtt connection after agent fallback pull")
	if Mqclient != nil {
		Mqclient.Disconnect(0)
	}
	if err := setupMQTT(server); err != nil {
		slog.Error("unable to connect to broker", "server", server.Broker, "error", err)
	}
}

func startPortableAgent(ctx context.Context) {
	portableAgent.Stop()
	err := portableAgent.Start(ctx, agent.Options{
		Handler: daemonAgentHandler{},
		Hooks: nmclient.ApplyPullHooks{
			PreserveConnections: nmclient.PreserveConnectedFlags,
			UpdateHost: func(host *schema.Host) {
				UpdateHostFromServer(host)
			},
		},
		EnableMQTT: false,
		BrokerConnected: func() bool {
			return Mqclient != nil && Mqclient.IsConnectionOpen() && Mqclient.IsConnected()
		},
		EnableFallbackPull: true,
		// Keep STUN/IP/metrics inside functions.Checkin for now (wireguard-aware).
		EnableCheckIn:   false,
		EnableMetrics:   false,
		EnableIGWHealth: false,
	})
	if err != nil {
		slog.Warn("agent: failed to start portable runtime", "error", err)
	}
}
