package device

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

const (
	exitFailoverCooldown = 90 * time.Second
	exitFailedTTL        = 10 * time.Minute
)

// ExitFailover manages auto/manual unhealthy-exit policy without host WireGuard.
type ExitFailover struct {
	mu           sync.Mutex
	busy         bool
	lastFailover time.Time
	failedMu     sync.Mutex
	failed       map[string]time.Time
}

// NewExitFailover creates a failover helper.
func NewExitFailover() *ExitFailover {
	return &ExitFailover{failed: map[string]time.Time{}}
}

// AutoExitModeActive is true when desired state says auto, or the server
// requires auto_select_exit_node on the network.
func AutoExitModeActive(opts Options, user, tenant, network, server, token string) bool {
	if config.GetDesiredAutoExit(user, tenant) {
		return true
	}
	network = strings.TrimSpace(network)
	if network == "" || strings.TrimSpace(token) == "" {
		return false
	}
	required, err := NetworkRequiresAutoExit(opts, network, server, token)
	return err == nil && required
}

// ResolveExitNetwork prefers stored exit network, then any connected network
// that requires server-enforced auto exit.
func ResolveExitNetwork(opts Options, user, tenant, server, token string) string {
	if n := strings.TrimSpace(config.GetDesiredExitNetwork(user, tenant)); n != "" {
		return n
	}
	if strings.TrimSpace(token) == "" {
		return ""
	}
	for name, node := range config.GetNodes() {
		if !node.Connected {
			continue
		}
		required, err := NetworkRequiresAutoExit(opts, name, server, token)
		if err == nil && required {
			return name
		}
	}
	return ""
}

// DesiredWantsIGW reports whether restore should re-select an exit.
func DesiredWantsIGW(user, tenant string) bool {
	if config.GetDesiredWantIGW(user, tenant) {
		return true
	}
	if strings.TrimSpace(config.GetDesiredEgressID(user, tenant)) != "" {
		return true
	}
	return config.GetDesiredAutoExit(user, tenant)
}

// HandleUnhealthy applies auto failover or clears a manual unhealthy exit.
// failedEgressIDs are egress ids known to belong to the failed peer (may be empty).
func (f *ExitFailover) HandleUnhealthy(opts Options, user, tenant, server, token string, failedEgressIDs []string) (*models.DeviceExitNode, error) {
	network := ResolveExitNetwork(opts, user, tenant, server, token)
	if token == "" || network == "" {
		return nil, fmt.Errorf("missing network or token for exit failover")
	}
	if !AutoExitModeActive(opts, user, tenant, network, server, token) {
		slog.Info("selected exit is unhealthy; clearing exit selection", "network", network)
		_, err := SelectExitNode(opts, network, token, "", true)
		_ = config.ClearDesiredExitNode(user, tenant)
		return nil, err
	}

	f.mu.Lock()
	if f.busy {
		f.mu.Unlock()
		return nil, fmt.Errorf("failover already in progress")
	}
	if !f.lastFailover.IsZero() && time.Since(f.lastFailover) < exitFailoverCooldown {
		remaining := exitFailoverCooldown - time.Since(f.lastFailover)
		f.mu.Unlock()
		return nil, fmt.Errorf("failover cooldown (%s remaining)", remaining.Round(time.Second))
	}
	f.busy = true
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.busy = false
		f.mu.Unlock()
	}()

	time.Sleep(500 * time.Millisecond)

	nodes, err := ListExitNodes(ListExitNodesOptions{Options: opts, RequireConnected: true}, network, token)
	if err != nil {
		return nil, err
	}
	nodes = AttachOverlayLatencies(network, nodes, AttachOverlayLatenciesOptions{})

	cur := strings.TrimSpace(config.GetDesiredEgressID(user, tenant))
	exclude := f.failedExcludeSet()
	if cur != "" {
		f.rememberFailed(cur)
		exclude[cur] = struct{}{}
	}
	for _, id := range failedEgressIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		f.rememberFailed(id)
		exclude[id] = struct{}{}
	}
	for i := range nodes {
		if nodes[i].Selected && strings.TrimSpace(nodes[i].EgressID) != "" {
			f.rememberFailed(nodes[i].EgressID)
			exclude[nodes[i].EgressID] = struct{}{}
		}
	}

	node, err := SelectNearestExitNode(opts, network, token, nodes, exclude)
	if err != nil {
		soft := map[string]struct{}{}
		if cur != "" {
			soft[cur] = struct{}{}
		}
		node, err = SelectNearestExitNode(opts, network, token, nodes, soft)
		if err != nil {
			return nil, err
		}
	}
	if node != nil {
		_ = config.SetDesiredAutoExitNode(user, tenant, network, node.EgressID)
	}
	f.mu.Lock()
	f.lastFailover = time.Now()
	f.mu.Unlock()
	slog.Info("auto-exit failover selected next exit",
		"network", network, "egress_id", node.EgressID)
	return node, nil
}

func (f *ExitFailover) rememberFailed(egressID string) {
	egressID = strings.TrimSpace(egressID)
	if egressID == "" {
		return
	}
	f.failedMu.Lock()
	defer f.failedMu.Unlock()
	if f.failed == nil {
		f.failed = map[string]time.Time{}
	}
	f.failed[egressID] = time.Now()
}

func (f *ExitFailover) failedExcludeSet() map[string]struct{} {
	f.failedMu.Lock()
	defer f.failedMu.Unlock()
	now := time.Now()
	out := make(map[string]struct{}, len(f.failed))
	for id, at := range f.failed {
		if now.Sub(at) > exitFailedTTL {
			delete(f.failed, id)
			continue
		}
		out[id] = struct{}{}
	}
	return out
}
