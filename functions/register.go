package functions

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/daemon"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
)

// Register - should be simple to register with a token
func Register(token string) error {
	if _, err := nmclient.ParseEnrollmentToken(token); err != nil {
		logger.FatalLog("could not read enrollment token")
	}
	resp, err := nmclient.RegisterWithServer(token)
	if err != nil {
		if errors.Is(err, auth.ErrMDMDenied) {
			fmt.Fprintln(os.Stderr, MDMDeniedMessage)
			logger.Log(0, "registration refused by server on MDM grounds")
			os.Exit(2)
		}
		if errors.Is(err, nmclient.ErrInvalidEnrollmentToken) {
			logger.FatalLog("could not read enrollment token")
		}
		logger.FatalLog("error registering with server", err.Error())
		return err
	}

	if config.CurrServer != "" && config.CurrServer != resp.ServerConf.Server {
		fmt.Println("WARNING: Joining any network on another server will disconnect netclient from the networks of the current server ->", config.CurrServer)
	}

	handleRegisterResponse(resp)
	return nil
}

// HandleRegisterResponse applies a device or CLI register response to local config.
func HandleRegisterResponse(registerResponse *models.RegisterResponse) {
	handleRegisterResponse(registerResponse)
}

func handleRegisterResponse(registerResponse *models.RegisterResponse) {
	if registerResponse == nil {
		return
	}
	if err := nmclient.ApplyRegisterResponse(registerResponse); err != nil {
		logger.Log(0, "failed to apply register response:", err.Error())
		return
	}
	// Keep host identity refresh behavior used by desktop/CLI after register.
	UpdateHostFromServer(&registerResponse.RequestedHost)

	nc := config.Netclient()
	owner := ""
	tenant := ""
	hostID := ""
	serverKey := config.CurrServer
	if nc != nil {
		owner = strings.TrimSpace(nc.OwnerUsername)
		tenant = strings.TrimSpace(nc.TenantID)
		hostID = nc.ID.String()
	}
	slog.Debug("HandleRegisterResponse applied",
		"server", serverKey, "host", hostID, "owner", owner, "tenant", tenant,
		"resp_owner", strings.TrimSpace(registerResponse.RequestedHost.OwnerUsername),
		"resp_tenant", strings.TrimSpace(registerResponse.ServerConf.TenantID),
		"owner_set", owner != "")
	// First desktop login registers before PUT /session can answer. Restarting
	// the Windows service here kills that request. Defer an in-process reset
	// until the login response is written. A CLI registration is another
	// process and still restarts the service.
	if daemon.IsDaemonProcess() {
		registrationResetPending.Store(true)
		registrationEnrollmentPending.Store(true)
		logger.Log(3, "device registration: reset deferred until login response")
	} else {
		logger.Log(3, "restart trigger: device registration")
		if err := daemon.Restart(); err != nil {
			logger.Log(3, "daemon restart failed:", err.Error())
		}
	}
	fmt.Printf("registered with server %s\n", serverKey)
}

var (
	registrationResetPending      atomic.Bool
	registrationEnrollmentPending atomic.Bool
)

// MarkRegistrationResetPending asks the daemon to rebuild against the server
// context written by a desktop login (e.g. CurrServer change). This is not a
// new device enroll — do not set registrationEnrollmentPending.
func MarkRegistrationResetPending() {
	registrationResetPending.Store(true)
}

// RegistrationResetPending reports that a desktop registration finished and
// the daemon still needs to pick up the new server. The GUI uses this window
// to show a registration transition instead of treating login as failed.
func RegistrationResetPending() bool {
	return registrationResetPending.Load()
}

// RegistrationEnrollmentPending reports a real RegisterDevice enroll in this
// login (not merely a server-context rebuild). GUI "Setting up…" uses this.
func RegistrationEnrollmentPending() bool {
	return registrationEnrollmentPending.Load()
}

// ApplyPendingRegistrationReset rebuilds the daemon in place after the login
// response has been written. The returned channel is closed when that rebuild
// finishes. Nil means nothing was pending.
func ApplyPendingRegistrationReset() <-chan struct{} {
	if !registrationResetPending.CompareAndSwap(true, false) {
		return nil
	}
	registrationEnrollmentPending.Store(false)
	slog.Debug("device registration: resetting in-process")
	done := daemon.RequestInProcessReset()
	if done == nil {
		slog.Debug("registration reset: in-process unavailable; falling back to daemon soft restart")
		if err := daemon.Restart(); err != nil {
			slog.Warn("daemon restart failed", "error", err)
		}
	}
	return done
}
