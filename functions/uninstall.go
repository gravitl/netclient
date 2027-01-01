package functions

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/dns"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/wireguard"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/scope"
)

// Uninstall - uninstalls networks from client
func Uninstall() ([]error, error) {
	allfaults := []error{}
	var err error

	netclient := config.Netclient()
	activeTenantID := netclient.TenantID

	for _, v := range config.Servers {
		netclient.TenantID = v.TenantID
		auth.CleanJwtToken()
		if err := hostUpdateWithServer(&v, models.HostUpdate{Action: models.DeleteHost}); err != nil {
			allfaults = append(allfaults, fmt.Errorf("failed to delete host on server %s: %w", v.Name, err))
		}
	}
	netclient.TenantID = activeTenantID

	if err = daemon.CleanUp(); err != nil {
		allfaults = append(allfaults, err)
	}

	if runtime.GOOS == "windows" {
		err = errors.New("if the install is from msi package, please complete the uninstall using the add/remove program. https://docs.netmaker.io/netclient.html#uninstalling%22")
	}
	return allfaults, err
}

// LeaveNetwork - client exits a network
func LeaveNetwork(network string, isDaemon bool) ([]error, error) {
	faults := []error{}
	node, ok := config.Nodes[network]
	if !ok {
		return faults, fmt.Errorf("not connected to network: %s", network)
	}
	if err := deleteNodeFromServer(&node); err != nil {
		if isDaemon {
			// not a failure: the server has often deleted the node already
			fmt.Printf("error deleting nodes from server %v", err)
		} else {
			faults = append(faults, fmt.Errorf("error deleting node from server: %w", err))
		}
	}
	// remove node from config
	if err := deleteLocalNetwork(&node); err != nil {
		faults = append(faults, fmt.Errorf("error deleting wireguard interface %w", err))
	}
	// re-configure interface if daemon is calling leave
	if isDaemon {
		faults = resetInterfaceUninstall(faults)
		// Leave never clears host-level CurrGw. Reapply would put 0.0.0.0/0
		// back through the deleted network's exit peer and black-hole traffic.
		if nc := config.Netclient(); nc != nil && (len(nc.CurrGwNmIP) > 0 || len(nc.CurrGwNmIP6) > 0) {
			logger.Log(0, "tearing down internet gateway (leave network)")
			if err := wireguard.RestoreInternetGw(); err != nil {
				slog.Warn("failed to restore default gateway", "error", err)
			}
		}
		wireguard.ReapplyInternetGwAfterIfaceRecreate()
		dns.ReconfigureNow(config.GetServer(node.Server))
	} else { // was called from CLI so restart daemon
		if err := daemon.Restart(); err != nil {
			faults = append(faults, fmt.Errorf("could not restart daemon after leave - %v", err.Error()))
		}
	}

	if len(faults) > 0 {
		return faults, errors.New("error(s) leaving nework")
	}
	return faults, nil
}

func resetInterfaceUninstall(faults []error) []error {
	mNMutex.Lock()
	defer mNMutex.Unlock()
	// Hold off IGW health checks while the iface has no peers.
	defer wireguard.BeginIfaceRebuild()()
	nc := wireguard.GetInterface()
	nc.Close()
	nc = wireguard.NewNCIface(config.Netclient(), config.GetNodes())
	nc.Create()
	if err := nc.Configure(); err != nil {
		faults = append(faults, fmt.Errorf("failed to configure interface during node removal - %v", err.Error()))
	} else {
		if err = wireguard.SetPeers(true); err != nil {
			faults = append(faults, fmt.Errorf("issue setting peers after node removal - %v", err.Error()))
		}
	}
	return faults
}

func deleteNodeFromServer(node *config.Node) error {
	server := config.GetServer(node.Server)
	if server == nil {
		return errors.New("server config not found")
	}
	if server.TenantID != node.TenantID {
		return errors.New("node doesn't belong to current server")
	}
	token, err := auth.Authenticate(server, config.Netclient())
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
	callForgetDesiredNetwork(node.Network)
	//remove node from nodes map
	config.DeleteNode(node.Network)
	server := config.GetServer(node.Server)
	if server != nil {
		//remove node from server node map
		delete(server.Nodes, node.Network)
		if len(server.Nodes) == 0 {
			logger.Log(3, "removing server peers", server.Name)
			config.DeleteServerHostPeerCfg()
		}
	}

	config.WriteNetclientConfig()
	config.WriteNodeConfig()
	config.WriteServerConfig()
	return nil
}
