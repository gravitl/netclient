package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const signalWrapInfo = "nm-pqc/v1/signal-wrap"

// WrapSignalPayload encrypts an inner PQC message with the local/peer WireGuard keys.
// The server can relay the result but cannot decrypt it.
func WrapSignalPayload(localPriv, peerPub []byte, fromPK, toPK, action string, plaintext []byte) (string, error) {
	key, err := deriveSignalWrapKey(localPriv, peerPub)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, signalWrapAD(fromPK, toPK, action))
	out := append(nonce, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// UnwrapSignalPayload decrypts a WG-wrapped inner PQC message.
func UnwrapSignalPayload(localPriv, peerPub []byte, fromPK, toPK, action, payload string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("pqc: bad signal payload encoding: %w", err)
	}
	key, err := deriveSignalWrapKey(localPriv, peerPub)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("pqc: signal payload too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, signalWrapAD(fromPK, toPK, action))
	if err != nil {
		return nil, errors.New("pqc: signal payload decrypt failed")
	}
	return pt, nil
}

func deriveSignalWrapKey(localPriv, peerPub []byte) ([]byte, error) {
	if len(localPriv) != 32 || len(peerPub) != 32 {
		return nil, errors.New("pqc: wireguard keys must be 32 bytes")
	}
	curve := ecdh.X25519()
	priv, err := curve.NewPrivateKey(localPriv)
	if err != nil {
		return nil, err
	}
	pub, err := curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, shared, nil)
	if err != nil {
		return nil, err
	}
	return hkdf.Expand(sha256.New, prk, signalWrapInfo, 32)
}

func signalWrapAD(fromPK, toPK, action string) []byte {
	return []byte(fromPK + "|" + toPK + "|" + action)
}
