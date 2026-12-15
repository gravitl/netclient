package pqc

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
)

// X-Wing as specified in draft-connolly-cfrg-xwing-kem-07.
const (
	XWingDraftRevision = "draft-connolly-cfrg-xwing-kem-07"

	xwingSeedSize   = 32
	xwingPKSize     = 1216 // 1184 ML-KEM-768 + 32 X25519
	xwingCTSize     = 1120 // 1088 ML-KEM-768 + 32 X25519
	xwingSSSize     = 32
	mlkem768PKSize  = 1184
	mlkem768CTSize  = 1088
	x25519Size      = 32
)

// XWingLabel = concat("\./", "/^\") = 5c2e2f2f5e5c
var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

// Domain-separated HKDF info labels for the Netmaker PQ AKE.
const (
	labelPSK      = "nm-pqc/v1/psk"
	labelMAC      = "nm-pqc/v1/mac"
	labelConfirm  = "nm-pqc/v1/confirm"
	labelActivate = "nm-pqc/v1/activate"
)

// DerivedKeys holds domain-separated secrets from one successful exchange.
// The WireGuard PSK must never be reused as a protocol MAC key.
type DerivedKeys struct {
	PSK      [32]byte
	MAC      [32]byte
	Confirm  [32]byte
	Activate [32]byte
}

// Zero overwrites derived key material.
func (d *DerivedKeys) Zero() {
	if d == nil {
		return
	}
	zero(d.PSK[:])
	zero(d.MAC[:])
	zero(d.Confirm[:])
	zero(d.Activate[:])
}

// XWingPrivateKey is an expanded X-Wing decapsulation key (kept in memory only).
type XWingPrivateKey struct {
	seed     [xwingSeedSize]byte
	mlkemDK  *mlkem.DecapsulationKey768
	x25519SK *ecdh.PrivateKey
	pk       []byte // cached encapsulation key
}

// PublicKey returns the 1216-byte X-Wing encapsulation key.
func (k *XWingPrivateKey) PublicKey() []byte {
	if k == nil {
		return nil
	}
	out := make([]byte, len(k.pk))
	copy(out, k.pk)
	return out
}

// Zero clears private material best-effort.
func (k *XWingPrivateKey) Zero() {
	if k == nil {
		return
	}
	zero(k.seed[:])
	k.mlkemDK = nil
	k.x25519SK = nil
	zero(k.pk)
	k.pk = nil
}

// GenerateXWingKeyPair creates a fresh ephemeral X-Wing key pair.
func GenerateXWingKeyPair() (*XWingPrivateKey, error) {
	var seed [xwingSeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, err
	}
	return expandXWingSeed(seed[:])
}

func expandXWingSeed(seed []byte) (*XWingPrivateKey, error) {
	if len(seed) != xwingSeedSize {
		return nil, errors.New("xwing: seed must be 32 bytes")
	}
	expanded := sha3.SumSHAKE256(seed, 96)

	mlkemDK, err := mlkem.NewDecapsulationKey768(expanded[0:64])
	if err != nil {
		return nil, fmt.Errorf("xwing: mlkem keygen: %w", err)
	}
	x25519SK, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, fmt.Errorf("xwing: x25519 keygen: %w", err)
	}

	pk := make([]byte, xwingPKSize)
	copy(pk[0:mlkem768PKSize], mlkemDK.EncapsulationKey().Bytes())
	copy(pk[mlkem768PKSize:], x25519SK.PublicKey().Bytes())

	k := &XWingPrivateKey{
		mlkemDK:  mlkemDK,
		x25519SK: x25519SK,
		pk:       pk,
	}
	copy(k.seed[:], seed)
	zero(expanded)
	return k, nil
}

// XWingEncapsulate encapsulates to pk and returns (ss, ct).
func XWingEncapsulate(pk []byte) (ss, ct []byte, err error) {
	if len(pk) != xwingPKSize {
		return nil, nil, errors.New("xwing: invalid public key length")
	}
	ekM, err := mlkem.NewEncapsulationKey768(pk[0:mlkem768PKSize])
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: parse mlkem pk: %w", err)
	}
	pkX := pk[mlkem768PKSize:]

	ekX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ctX := ekX.PublicKey().Bytes()
	peerX, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: parse x25519 pk: %w", err)
	}
	ssX, err := ekX.ECDH(peerX)
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM := ekM.Encapsulate()
	ss = xwingCombiner(ssM, ssX, ctX, pkX)
	ct = make([]byte, xwingCTSize)
	copy(ct[0:mlkem768CTSize], ctM)
	copy(ct[mlkem768CTSize:], ctX)
	zero(ssM)
	zero(ssX)
	return ss, ct, nil
}

// XWingDecapsulate recovers the shared secret from ct using sk.
func XWingDecapsulate(sk *XWingPrivateKey, ct []byte) ([]byte, error) {
	if sk == nil || sk.mlkemDK == nil || sk.x25519SK == nil {
		return nil, errors.New("xwing: nil private key")
	}
	if len(ct) != xwingCTSize {
		return nil, errors.New("xwing: invalid ciphertext length")
	}
	ssM, err := sk.mlkemDK.Decapsulate(ct[0:mlkem768CTSize])
	if err != nil {
		return nil, err
	}
	ctX := ct[mlkem768CTSize:]
	peerX, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, err
	}
	ssX, err := sk.x25519SK.ECDH(peerX)
	if err != nil {
		return nil, err
	}
	pkX := sk.pk[mlkem768PKSize:]
	ss := xwingCombiner(ssM, ssX, ctX, pkX)
	zero(ssM)
	zero(ssX)
	return ss, nil
}

func xwingCombiner(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

// DeriveSessionKeys expands the hybrid shared secret with the canonical transcript.
func DeriveSessionKeys(ss []byte, transcript []byte) (DerivedKeys, error) {
	var out DerivedKeys
	if len(ss) != xwingSSSize {
		return out, errors.New("derive: invalid shared secret length")
	}
	prk, err := hkdf.Extract(sha256.New, ss, transcript)
	if err != nil {
		return out, err
	}
	if err := expandLabel(prk, labelPSK, out.PSK[:]); err != nil {
		return out, err
	}
	if err := expandLabel(prk, labelMAC, out.MAC[:]); err != nil {
		return out, err
	}
	if err := expandLabel(prk, labelConfirm, out.Confirm[:]); err != nil {
		return out, err
	}
	if err := expandLabel(prk, labelActivate, out.Activate[:]); err != nil {
		return out, err
	}
	zero(prk)
	return out, nil
}

func expandLabel(prk []byte, label string, dst []byte) error {
	out, err := hkdf.Expand(sha256.New, prk, label, len(dst))
	if err != nil {
		return err
	}
	copy(dst, out)
	zero(out)
	return nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func clone32(b []byte) *[32]byte {
	if len(b) < 32 {
		return nil
	}
	var out [32]byte
	copy(out[:], b[:32])
	return &out
}

func clear32(p *[32]byte) {
	if p != nil {
		zero(p[:])
	}
}
