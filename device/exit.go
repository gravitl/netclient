package device

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gravitl/netmaker/models"
)

const (
	exitNodeLatencyNone int64 = 0
	exitNodeLatencyTO   int64 = 1<<63 - 1
)

// ListExitNodesOptions controls exit listing behavior.
type ListExitNodesOptions struct {
	Options
	RequireConnected bool
	// AllowDisconnected lists exits without requiring local Connected (desktop UI restore).
	AllowDisconnected bool
}

// ListExitNodes returns internet egress exit nodes for the network from the server.
// It does not attach overlay latency probes (callers may fill LatencyMs).
func ListExitNodes(listOpts ListExitNodesOptions, network, token string) ([]models.DeviceExitNode, error) {
	if network == "" {
		return nil, fmt.Errorf("network is required")
	}
	connected := NetworkLocallyConnected(network)
	if !connected && listOpts.RequireConnected && !listOpts.AllowDisconnected {
		return nil, ErrNetworkNotConnected
	}
	path := "/api/v1/device/networks/" + url.PathEscape(network) + "/exit_nodes"
	resp, err := Request(listOpts.Options, http.MethodGet, path, token, nil)
	if err != nil {
		return nil, err
	}
	var nodes []models.DeviceExitNode
	if err := DecodeResponse(resp, &nodes); err != nil {
		return nil, err
	}
	if nodes == nil {
		nodes = []models.DeviceExitNode{}
	}
	return nodes, nil
}

// GetSelectedExitNode returns the currently selected exit node, or nil if none.
func GetSelectedExitNode(opts Options, network, token string, requireConnected bool) (*models.DeviceExitNode, error) {
	if network == "" {
		return nil, fmt.Errorf("network is required")
	}
	if requireConnected && !NetworkLocallyConnected(network) {
		return nil, ErrNetworkNotConnected
	}
	path := "/api/v1/device/networks/" + url.PathEscape(network) + "/exit_node"
	resp, err := Request(opts, http.MethodGet, path, token, nil)
	if err != nil {
		return nil, err
	}
	var node models.DeviceExitNode
	if err := DecodeResponse(resp, &node); err != nil {
		return nil, err
	}
	if node.EgressID == "" {
		return nil, nil
	}
	return &node, nil
}

// PutExitNode selects or clears (empty egressID) the exit node on the server.
func PutExitNode(opts Options, network, token, egressID string, force bool) (*models.DeviceExitNode, error) {
	return PutExitNodeTimeout(opts, network, token, egressID, force, 0)
}

// PutExitNodeTimeout is PutExitNode with an optional single-attempt timeout.
func PutExitNodeTimeout(opts Options, network, token, egressID string, force bool, timeout time.Duration) (*models.DeviceExitNode, error) {
	if network == "" {
		return nil, fmt.Errorf("network is required")
	}
	path := "/api/v1/device/networks/" + url.PathEscape(network) + "/exit_node"
	resp, err := RequestWithHost(opts, http.MethodPut, path, token, models.DeviceExitNodeSelectionReq{
		EgressID: egressID,
		Force:    force,
	}, true, timeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(egressID) == "" {
		_ = DecodeResponse(resp, nil)
		return nil, nil
	}
	var node models.DeviceExitNode
	if err := DecodeResponse(resp, &node); err != nil {
		return nil, err
	}
	if ExitAssignUnconfirmed(egressID, node.EgressID) {
		return nil, fmt.Errorf("server did not assign exit node %s", egressID)
	}
	return &node, nil
}

// SelectExitNode selects an exit (or clears when egressID is empty).
// requireConnected is enforced for non-empty egressID.
func SelectExitNode(opts Options, network, token, egressID string, requireConnected bool) (*models.DeviceExitNode, error) {
	egressID = strings.TrimSpace(egressID)
	if egressID != "" && requireConnected && !NetworkLocallyConnected(network) {
		return nil, ErrNetworkNotConnected
	}
	return PutExitNode(opts, network, token, egressID, false)
}

// SelectNearestExitNode picks the nearest available exit from nodes (by LatencyMs/Status)
// and selects it on the server. When switching, clears first with force=true.
func SelectNearestExitNode(opts Options, network, token string, nodes []models.DeviceExitNode, exclude map[string]struct{}) (*models.DeviceExitNode, error) {
	if network == "" {
		return nil, fmt.Errorf("network is required")
	}
	if !NetworkLocallyConnected(network) {
		return nil, ErrNetworkNotConnected
	}
	var err error
	if nodes == nil {
		nodes, err = ListExitNodes(ListExitNodesOptions{Options: opts, RequireConnected: true}, network, token)
		if err != nil {
			return nil, err
		}
	}
	pick, ok := PickNearestAvailableExitNode(nodes, exclude)
	if !ok || strings.TrimSpace(pick.EgressID) == "" {
		return nil, fmt.Errorf("no available exit nodes on network %s", network)
	}
	current, _ := GetSelectedExitNode(opts, network, token, true)
	if current != nil && strings.TrimSpace(current.EgressID) != "" && current.EgressID != pick.EgressID {
		if _, err := PutExitNode(opts, network, token, "", true); err != nil {
			return nil, err
		}
	}
	if current == nil || current.EgressID != pick.EgressID {
		node, err := PutExitNode(opts, network, token, pick.EgressID, false)
		if err != nil {
			return nil, err
		}
		if node == nil || node.EgressID == "" {
			return nil, fmt.Errorf("server did not select exit node %s", pick.EgressID)
		}
		return node, nil
	}
	return &pick, nil
}

// ExitAssignUnconfirmed is true when we asked for an exit and the server returned none.
func ExitAssignUnconfirmed(requested, returned string) bool {
	return strings.TrimSpace(requested) != "" && strings.TrimSpace(returned) == ""
}

// PickNearestAvailableExitNode chooses the best Status=true exit by LatencyMs.
func PickNearestAvailableExitNode(nodes []models.DeviceExitNode, exclude map[string]struct{}) (models.DeviceExitNode, bool) {
	if len(nodes) == 0 {
		return models.DeviceExitNode{}, false
	}
	excluded := func(id string) bool {
		if id == "" || len(exclude) == 0 {
			return false
		}
		_, ok := exclude[id]
		return ok
	}
	var bestUp *models.DeviceExitNode
	for i := range nodes {
		n := &nodes[i]
		if excluded(n.EgressID) || !n.Status {
			continue
		}
		if bestUp == nil || exitNodeBetterLatency(n, bestUp) {
			bestUp = n
		}
	}
	if bestUp != nil {
		return *bestUp, true
	}
	return models.DeviceExitNode{}, false
}

func exitNodeBetterLatency(a, b *models.DeviceExitNode) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	aOK := a.LatencyMs > exitNodeLatencyNone && a.LatencyMs < exitNodeLatencyTO
	bOK := b.LatencyMs > exitNodeLatencyNone && b.LatencyMs < exitNodeLatencyTO
	if aOK != bOK {
		return aOK
	}
	if aOK && bOK && a.LatencyMs != b.LatencyMs {
		return a.LatencyMs < b.LatencyMs
	}
	if a.Nearest != b.Nearest {
		return a.Nearest
	}
	return a.EgressID < b.EgressID
}
