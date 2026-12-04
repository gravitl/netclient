package nmclient

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/scope"
)

// SetNetworkConnected updates the local Connected flag and persists nodes.json.
func SetNetworkConnected(network string, connected bool) error {
	nodes := config.GetNodes()
	node, ok := nodes[network]
	if !ok {
		return errors.New("no such network")
	}
	node.Connected = connected
	config.UpdateNodeMap(node.Network, node)
	return config.WriteNodeConfig()
}

// PublishNodeUpdate notifies the server of a node state change via HTTP fallback.
func PublishNodeUpdate(node *config.Node) error {
	if node == nil {
		return errors.New("nil node")
	}
	server := config.GetServer(config.CurrServer)
	if server == nil {
		return errors.New("server config not found")
	}
	host := config.Netclient()
	if host == nil {
		return fmt.Errorf("no configured host found")
	}
	token, err := auth.AuthenticateWithOptions(server, host, auth.AuthenticateOptions{
		CleanupOnUnauthorized: false,
	})
	if err != nil {
		return err
	}
	hu := models.HostUpdate{
		Action: models.UpdateNode,
		Node:   models.Node{CommonNode: node.CommonNode},
		Host:   host.Host,
	}
	url := fmt.Sprintf("https://%s/api/v1/fallback/host/%s", server.API, host.ID.String())
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	auth.ApplyAPIHeaders(headers, token, host)
	headers.Set(scope.HeaderTenantID, host.TenantID)
	_, err = ncutils.SendRequest(http.MethodPut, url, headers, hu)
	if err != nil {
		logger.Log(0, "network:", node.Network, "node update was not published:", err.Error())
		return err
	}
	logger.Log(0, "network:", node.Network, "sent a node update to server for node", host.Name, ", ", node.ID.String())
	return nil
}

// LeaveNetwork deletes the node from the server and local config.
// It does not touch WireGuard devices or OS daemons.
func LeaveNetwork(network string) error {
	node, ok := config.GetNodes()[network]
	if !ok {
		return fmt.Errorf("not connected to network: %s", network)
	}
	if err := deleteNodeFromServer(&node); err != nil {
		logger.Log(0, "error deleting node from server:", err.Error())
	}
	return deleteLocalNetwork(&node)
}

func deleteNodeFromServer(node *config.Node) error {
	server := config.GetServer(node.Server)
	if server == nil {
		return errors.New("server config not found")
	}
	if server.TenantID != node.TenantID {
		return errors.New("node doesn't belong to current server")
	}
	token, err := auth.AuthenticateWithOptions(server, config.Netclient(), auth.AuthenticateOptions{
		CleanupOnUnauthorized: false,
	})
	if err != nil {
		return fmt.Errorf("unable to authenticate %w", err)
	}
	host := config.Netclient()
	url := fmt.Sprintf("https://%s/api/nodes/%s/%s", server.API, node.Network, node.ID.String())
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	auth.ApplyAPIHeaders(headers, token, host)
	headers.Set("requestfrom", "node")
	headers.Set(scope.HeaderTenantID, host.TenantID)
	_, err = ncutils.SendRequest(http.MethodDelete, url, headers, nil)
	if err != nil {
		return fmt.Errorf("error deleting node from network %s on server: %v", node.Network, err)
	}
	return nil
}

func deleteLocalNetwork(node *config.Node) error {
	nodetodelete := config.GetNode(node.Network)
	if nodetodelete.Network == "" {
		return errors.New("no such network")
	}
	config.DeleteNode(node.Network)
	server := config.GetServer(node.Server)
	if server != nil {
		delete(server.Nodes, node.Network)
		if len(server.Nodes) == 0 {
			logger.Log(3, "removing server peers", server.Name)
			config.DeleteServerHostPeerCfg()
		}
	}
	_ = config.WriteNetclientConfig()
	_ = config.WriteNodeConfig()
	_ = config.WriteServerConfig()
	return nil
}
