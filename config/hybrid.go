package config

import (
	"bytes"
	"crypto/mlkem"
	"fmt"
)

// HybridSecret is the ML-KEM-768 secret this host shares with a server. A
// stored value is never modified, only replaced.
type HybridSecret struct {
	// ServerKey is the server's ML-KEM public key the secret was made for.
	ServerKey  []byte `json:"server_key"`
	Secret     []byte `json:"secret"`
	Ciphertext []byte `json:"ciphertext"`
	// Confirmed is set once the server has stored Ciphertext.
	Confirmed bool `json:"confirmed"`
}

// EnsureHybridSecret returns the ML-KEM secret shared with the named server,
// creating one if there is none yet or the server's key changed. It returns nil
// if the server has not published an ML-KEM key.
func EnsureHybridSecret(name string) (*HybridSecret, error) {
	hybrid, created, err := ensureHybridSecret(name)
	if err != nil || !created {
		return hybrid, err
	}
	// Persist before use, so a restart can still read messages encrypted with it.
	return hybrid, WriteServerConfig()
}

func ensureHybridSecret(name string) (hybrid *HybridSecret, created bool, err error) {
	serverMutex.Lock()
	defer serverMutex.Unlock()
	server, ok := Servers[name]
	if !ok {
		return nil, false, fmt.Errorf("server %s not found in config", name)
	}
	if len(server.MLKEMKey) == 0 || (server.HybridSecret != nil && bytes.Equal(server.HybridSecret.ServerKey, server.MLKEMKey)) {
		return server.HybridSecret, false, nil
	}
	serverKey, err := mlkem.NewEncapsulationKey768(server.MLKEMKey)
	if err != nil {
		return nil, false, err
	}
	secret, ciphertext := serverKey.Encapsulate()
	server.HybridSecret = &HybridSecret{ServerKey: server.MLKEMKey, Secret: secret, Ciphertext: ciphertext}
	Servers[name] = server
	return server.HybridSecret, true, nil
}

// ConfirmHybridSecret records that the named server has stored ciphertext.
func ConfirmHybridSecret(name string, ciphertext []byte) error {
	if !confirmHybridSecret(name, ciphertext) {
		return nil
	}
	return WriteServerConfig()
}

func confirmHybridSecret(name string, ciphertext []byte) (changed bool) {
	serverMutex.Lock()
	defer serverMutex.Unlock()
	server, ok := Servers[name]
	if !ok || server.HybridSecret == nil || server.HybridSecret.Confirmed || !bytes.Equal(server.HybridSecret.Ciphertext, ciphertext) {
		return false
	}
	hybridSecret := *server.HybridSecret
	hybridSecret.Confirmed = true
	server.HybridSecret = &hybridSecret
	Servers[name] = server
	return true
}
