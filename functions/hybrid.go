package functions

import (
	"errors"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/models"
	nmncutils "github.com/gravitl/netmaker/netclient/ncutils"
	"golang.org/x/exp/slog"
)

// serverSupportsHybrid reports whether the server's version supports hybrid
// (X25519 + ML-KEM) traffic keys.
func serverSupportsHybrid(server *config.Server) bool {
	if server.Version == "" {
		return false
	}
	supported, err := versionLessThan(nmncutils.LastClassicTrafficKeyVersion, server.Version)
	return err == nil && supported
}

// usesHybridTrafficKey reports whether messages to and from server must use the
// hybrid key: its version supports it and it has stored our ML-KEM ciphertext.
func usesHybridTrafficKey(server *config.Server) bool {
	return server.HybridSecret != nil && server.HybridSecret.Confirmed && serverSupportsHybrid(server)
}

// deriveHybridTrafficKey computes the hybrid key shared with server for one direction.
func deriveHybridTrafficKey(server *config.Server, direction string) (*[32]byte, error) {
	if server.HybridSecret == nil {
		return nil, errors.New("no ML-KEM secret shared with server")
	}
	hostPrivKey, err := ncutils.ConvertBytesToKey(config.Netclient().TrafficKeyPrivate)
	if err != nil {
		return nil, err
	}
	serverPubKey, err := ncutils.ConvertBytesToKey(server.TrafficKey)
	if err != nil {
		return nil, err
	}
	return nmncutils.DeriveHybridKey(hostPrivKey, serverPubKey, server.HybridSecret.Secret, server.HybridSecret.Ciphertext, direction)
}

// hybridCiphertextFor returns the ML-KEM ciphertext to send with a host update,
// or nil if it should not carry one. Only UpdateHost and CheckIn do, because
// those are the updates that also tell the server this host's version. Resending
// it on every check-in lets the two sides recover if the server loses it.
func hybridCiphertextFor(server *config.Server, action models.HostMqAction) []byte {
	if (action != models.UpdateHost && action != models.CheckIn) || !serverSupportsHybrid(server) {
		return nil
	}
	hybrid, err := config.EnsureHybridSecret(server.Name)
	if err != nil {
		slog.Warn("could not set up hybrid traffic key", "server", server.Name, "error", err)
		return nil
	}
	if hybrid == nil {
		return nil
	}
	return hybrid.Ciphertext
}
