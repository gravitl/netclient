package nmclient

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/exp/slog"
)

const trafficKeyHKDFInfo = "netmaker-traffic-key-v1"

// DecryptServerMsg decrypts a broker payload from serverName using the same
// scheme order as the daemon (ECDH AES-GCM, legacy public-key AES-GCM, nacl box).
func DecryptServerMsg(serverName string, payload []byte) ([]byte, error) {
	server := config.GetServer(serverName)
	if server == nil {
		return nil, fmt.Errorf("server config is nil for %s", serverName)
	}

	key, keyErr := deriveTrafficKey(server)
	if keyErr != nil {
		slog.Warn("could not derive ECDH traffic key, falling back to legacy decrypt schemes",
			"server", serverName, "error", keyErr)
	} else if data, err := decryptAESGCM(key, payload); err == nil {
		return unzipPayload(data)
	}

	trafficKeyPublic := config.Netclient().TrafficKeyPublic
	if len(trafficKeyPublic) < 32 {
		slog.Warn("traffic public key is too short to use for legacy decrypt", "length", len(trafficKeyPublic))
	} else if data, err := decryptAESGCM(trafficKeyPublic[0:32], payload); err == nil {
		slog.Debug("decrypted server message with legacy public-key-as-AES-key scheme", "server", serverName)
		return unzipPayload(data)
	}

	return decryptNaclMsg(serverName, payload)
}

func deriveTrafficKey(server *config.Server) ([]byte, error) {
	hostPrivKey, err := ncutils.ConvertBytesToKey(config.Netclient().TrafficKeyPrivate)
	if err != nil {
		return nil, err
	}
	serverPubKey, err := ncutils.ConvertBytesToKey(server.TrafficKey)
	if err != nil {
		return nil, err
	}
	return deriveSharedKey(hostPrivKey, serverPubKey)
}

func deriveSharedKey(localPrivate, remotePublic *[32]byte) ([]byte, error) {
	var shared [32]byte
	box.Precompute(&shared, remotePublic, localPrivate)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared[:], nil, []byte(trafficKeyHKDFInfo)), key); err != nil {
		return nil, err
	}
	return key, nil
}

func decryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := aesGCM.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short: %d bytes", nonceSize)
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return aesGCM.Open(nil, nonce, ciphertext, nil)
}

func unzipPayload(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewBuffer(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var resB bytes.Buffer
	if _, err := resB.ReadFrom(r); err != nil {
		return nil, err
	}
	return resB.Bytes(), nil
}

func decryptNaclMsg(serverName string, msg []byte) ([]byte, error) {
	if len(msg) <= 24 {
		return nil, fmt.Errorf("received invalid message from broker")
	}
	host := config.Netclient()
	diskKey, err := ncutils.ConvertBytesToKey(host.TrafficKeyPrivate)
	if err != nil {
		return nil, err
	}
	server := config.GetServer(serverName)
	if server == nil {
		return nil, errors.New("nil server for " + serverName)
	}
	serverPubKey, err := ncutils.ConvertBytesToKey(server.TrafficKey)
	if err != nil {
		return nil, err
	}
	return deChunk(msg, serverPubKey, diskKey)
}

var splitKey = []byte("|(,)(,)|")

func deChunk(chunkedMsg []byte, senderPublicKey, recipientPrivateKey *[32]byte) ([]byte, error) {
	chunks := bytes.Split(chunkedMsg, splitKey)
	var totalMsg []byte
	for i := range chunks {
		decoded, err := boxDecrypt(chunks[i], senderPublicKey, recipientPrivateKey)
		if err != nil {
			return nil, err
		}
		totalMsg = append(totalMsg, decoded...)
	}
	return totalMsg, nil
}

func boxDecrypt(encrypted []byte, senderPublicKey, recipientPrivateKey *[32]byte) ([]byte, error) {
	if len(encrypted) < 24 {
		return nil, fmt.Errorf("encrypted message too short")
	}
	var decryptNonce [24]byte
	copy(decryptNonce[:], encrypted[:24])
	decrypted, ok := box.Open(nil, encrypted[24:], &decryptNonce, senderPublicKey, recipientPrivateKey)
	if !ok {
		return nil, fmt.Errorf("could not decrypt message")
	}
	return decrypted, nil
}
