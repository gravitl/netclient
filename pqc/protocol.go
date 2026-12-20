package pqc

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// ProtocolVersion is the Netmaker PQ AKE version.
	ProtocolVersion uint16 = 1
	// AlgorithmSuite identifies X-Wing + HKDF-SHA256 + HMAC-SHA256.
	AlgorithmSuite = "xwing-mlkem768-x25519+hkdf-sha256+hmac-sha256"

	Magic = "NM-PQC/1"

	MsgCapabilities     byte = 0x01
	MsgExchangeInit     byte = 0x02
	MsgExchangeResp     byte = 0x03
	MsgKeyConfirm       byte = 0x04
	MsgActivatePrepare  byte = 0x05
	MsgActivateAck      byte = 0x06
	MsgActivateCommit   byte = 0x07
	MsgStatus           byte = 0x08
	MsgNegotiateRequest byte = 0x09

	maxFrameSize  = 8 << 10 // 8 KiB
	exchangeIDLen = 16
)

// Role identifies exchange roles for transcript binding.
type Role string

const (
	RoleInitiator Role = "initiator"
	RoleResponder Role = "responder"
)

// Frame is a length-prefixed PQ protocol message.
type Frame struct {
	Type    byte
	Payload []byte
}

// EncodeFrame serializes a frame: magic(8) | type(1) | len(u32 BE) | payload.
func EncodeFrame(msgType byte, payload []byte) ([]byte, error) {
	if len(payload) > maxFrameSize {
		return nil, errors.New("pqc: frame too large")
	}
	buf := make([]byte, 0, len(Magic)+1+4+len(payload))
	buf = append(buf, Magic...)
	buf = append(buf, msgType)
	var ln [4]byte
	binary.BigEndian.PutUint32(ln[:], uint32(len(payload)))
	buf = append(buf, ln[:]...)
	buf = append(buf, payload...)
	return buf, nil
}

// DecodeFrame parses one frame from b; returns remaining bytes.
func DecodeFrame(b []byte) (Frame, []byte, error) {
	min := len(Magic) + 1 + 4
	if len(b) < min {
		return Frame{}, nil, errors.New("pqc: short frame header")
	}
	if string(b[:len(Magic)]) != Magic {
		return Frame{}, nil, errors.New("pqc: bad magic")
	}
	msgType := b[len(Magic)]
	n := binary.BigEndian.Uint32(b[len(Magic)+1 : len(Magic)+5])
	if n > maxFrameSize {
		return Frame{}, nil, errors.New("pqc: frame length exceeds limit")
	}
	total := min + int(n)
	if len(b) < total {
		return Frame{}, nil, errors.New("pqc: incomplete frame")
	}
	payload := make([]byte, n)
	copy(payload, b[min:total])
	return Frame{Type: msgType, Payload: payload}, b[total:], nil
}

// appendLP appends a length-prefixed byte string to buf.
func appendLP(buf, field []byte) []byte {
	var ln [4]byte
	binary.BigEndian.PutUint32(ln[:], uint32(len(field)))
	buf = append(buf, ln[:]...)
	buf = append(buf, field...)
	return buf
}

func readLP(b []byte) (field, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("pqc: short length prefix")
	}
	n := binary.BigEndian.Uint32(b[:4])
	if int(n) > maxFrameSize || len(b) < 4+int(n) {
		return nil, nil, errors.New("pqc: invalid length-prefixed field")
	}
	field = b[4 : 4+n]
	return field, b[4+n:], nil
}

// TranscriptParts are bound into the AKE transcript.
type TranscriptParts struct {
	Version       uint16
	Suite         string
	ExchangeID    []byte
	InitiatorWGPK string
	ResponderWGPK string
	LocalRole     Role
	PeerXWingPK   []byte
	Ciphertext    []byte
	Capabilities  []byte
	Epoch         uint64
}

// CanonicalTranscript builds an unambiguous byte encoding of the exchange context.
func CanonicalTranscript(p TranscriptParts) []byte {
	var buf []byte
	var ver [2]byte
	binary.BigEndian.PutUint16(ver[:], p.Version)
	buf = appendLP(buf, ver[:])
	buf = appendLP(buf, []byte(p.Suite))
	buf = appendLP(buf, p.ExchangeID)
	buf = appendLP(buf, []byte(p.InitiatorWGPK))
	buf = appendLP(buf, []byte(p.ResponderWGPK))
	buf = appendLP(buf, []byte(p.LocalRole))
	buf = appendLP(buf, p.PeerXWingPK)
	buf = appendLP(buf, p.Ciphertext)
	buf = appendLP(buf, p.Capabilities)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], p.Epoch)
	buf = appendLP(buf, ep[:])
	return buf
}

// CapabilitiesPayload advertises PQ support.
type CapabilitiesPayload struct {
	Version    uint16
	Suite      string
	Enabled    bool
	LocalWGPK  string
	InstanceID string
}

func EncodeCapabilities(c CapabilitiesPayload) []byte {
	var buf []byte
	var ver [2]byte
	binary.BigEndian.PutUint16(ver[:], c.Version)
	buf = appendLP(buf, ver[:])
	buf = appendLP(buf, []byte(c.Suite))
	if c.Enabled {
		buf = appendLP(buf, []byte{1})
	} else {
		buf = appendLP(buf, []byte{0})
	}
	buf = appendLP(buf, []byte(c.LocalWGPK))
	buf = appendLP(buf, []byte(c.InstanceID))
	return buf
}

func DecodeCapabilities(b []byte) (CapabilitiesPayload, error) {
	var c CapabilitiesPayload
	ver, b, err := readLP(b)
	if err != nil || len(ver) != 2 {
		return c, errors.New("pqc: bad capabilities version")
	}
	c.Version = binary.BigEndian.Uint16(ver)
	suite, b, err := readLP(b)
	if err != nil {
		return c, err
	}
	c.Suite = string(suite)
	en, b, err := readLP(b)
	if err != nil || len(en) != 1 {
		return c, errors.New("pqc: bad capabilities enabled")
	}
	c.Enabled = en[0] == 1
	pk, b, err := readLP(b)
	if err != nil {
		return c, err
	}
	c.LocalWGPK = string(pk)
	id, _, err := readLP(b)
	if err != nil {
		return c, err
	}
	c.InstanceID = string(id)
	return c, nil
}

// ExchangeInitPayload is sent by the initiator.
type ExchangeInitPayload struct {
	ExchangeID    []byte
	InitiatorWGPK string
	ResponderWGPK string
	XWingPK       []byte
	Epoch         uint64
}

func EncodeExchangeInit(p ExchangeInitPayload) []byte {
	var buf []byte
	buf = appendLP(buf, p.ExchangeID)
	buf = appendLP(buf, []byte(p.InitiatorWGPK))
	buf = appendLP(buf, []byte(p.ResponderWGPK))
	buf = appendLP(buf, p.XWingPK)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], p.Epoch)
	buf = appendLP(buf, ep[:])
	return buf
}

func DecodeExchangeInit(b []byte) (ExchangeInitPayload, error) {
	var p ExchangeInitPayload
	id, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.ExchangeID = append([]byte{}, id...)
	a, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.InitiatorWGPK = string(a)
	r, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.ResponderWGPK = string(r)
	pk, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.XWingPK = append([]byte{}, pk...)
	ep, _, err := readLP(b)
	if err != nil || len(ep) != 8 {
		return p, errors.New("pqc: bad epoch")
	}
	p.Epoch = binary.BigEndian.Uint64(ep)
	return p, nil
}

// ExchangeRespPayload is sent by the responder.
type ExchangeRespPayload struct {
	ExchangeID []byte
	Ciphertext []byte
	MAC        []byte // HMAC over transcript with session MAC key after derivation on responder...
	// Actually MAC is computed after both have ss. Responder includes confirm tag instead.
	ConfirmTag []byte
}

func EncodeExchangeResp(p ExchangeRespPayload) []byte {
	var buf []byte
	buf = appendLP(buf, p.ExchangeID)
	buf = appendLP(buf, p.Ciphertext)
	buf = appendLP(buf, p.ConfirmTag)
	return buf
}

func DecodeExchangeResp(b []byte) (ExchangeRespPayload, error) {
	var p ExchangeRespPayload
	id, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.ExchangeID = append([]byte{}, id...)
	ct, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.Ciphertext = append([]byte{}, ct...)
	tag, _, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.ConfirmTag = append([]byte{}, tag...)
	return p, nil
}

// KeyConfirmPayload is direction-specific confirmation.
type KeyConfirmPayload struct {
	ExchangeID []byte
	Role       Role
	Tag        []byte
}

func EncodeKeyConfirm(p KeyConfirmPayload) []byte {
	var buf []byte
	buf = appendLP(buf, p.ExchangeID)
	buf = appendLP(buf, []byte(p.Role))
	buf = appendLP(buf, p.Tag)
	return buf
}

func DecodeKeyConfirm(b []byte) (KeyConfirmPayload, error) {
	var p KeyConfirmPayload
	id, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.ExchangeID = append([]byte{}, id...)
	role, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.Role = Role(role)
	tag, _, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.Tag = append([]byte{}, tag...)
	return p, nil
}

// ActivationPayload coordinates PSK install.
type ActivationPayload struct {
	ExchangeID []byte
	Epoch      uint64
	Mode       string // "initial-reset" | "inplace-rotate"
	MAC        []byte
}

func EncodeActivation(p ActivationPayload) []byte {
	var buf []byte
	buf = appendLP(buf, p.ExchangeID)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], p.Epoch)
	buf = appendLP(buf, ep[:])
	buf = appendLP(buf, []byte(p.Mode))
	buf = appendLP(buf, p.MAC)
	return buf
}

func DecodeActivation(b []byte) (ActivationPayload, error) {
	var p ActivationPayload
	id, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.ExchangeID = append([]byte{}, id...)
	ep, b, err := readLP(b)
	if err != nil || len(ep) != 8 {
		return p, errors.New("pqc: bad activation epoch")
	}
	p.Epoch = binary.BigEndian.Uint64(ep)
	mode, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.Mode = string(mode)
	mac, _, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.MAC = append([]byte{}, mac...)
	return p, nil
}

// StatusPayload reports non-secret peer PQ status.
type StatusPayload struct {
	LocalWGPK     string
	State         string
	Verified      bool
	Epoch         uint64
	InstanceID    string
	WantNegotiate bool
}

func EncodeStatus(p StatusPayload) []byte {
	var buf []byte
	buf = appendLP(buf, []byte(p.LocalWGPK))
	buf = appendLP(buf, []byte(p.State))
	if p.Verified {
		buf = appendLP(buf, []byte{1})
	} else {
		buf = appendLP(buf, []byte{0})
	}
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], p.Epoch)
	buf = appendLP(buf, ep[:])
	buf = appendLP(buf, []byte(p.InstanceID))
	if p.WantNegotiate {
		buf = appendLP(buf, []byte{1})
	} else {
		buf = appendLP(buf, []byte{0})
	}
	return buf
}

func DecodeStatus(b []byte) (StatusPayload, error) {
	var p StatusPayload
	pk, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.LocalWGPK = string(pk)
	st, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.State = string(st)
	v, b, err := readLP(b)
	if err != nil || len(v) != 1 {
		return p, errors.New("pqc: bad verified")
	}
	p.Verified = v[0] == 1
	ep, b, err := readLP(b)
	if err != nil || len(ep) != 8 {
		return p, errors.New("pqc: bad status epoch")
	}
	p.Epoch = binary.BigEndian.Uint64(ep)
	id, b, err := readLP(b)
	if err != nil {
		return p, err
	}
	p.InstanceID = string(id)
	w, _, err := readLP(b)
	if err != nil || len(w) != 1 {
		return p, errors.New("pqc: bad want negotiate")
	}
	p.WantNegotiate = w[0] == 1
	return p, nil
}

// ConfirmTag computes a direction-specific confirmation HMAC.
func ConfirmTag(confirmKey []byte, exchangeID []byte, role Role, initiatorWG, responderWG string, epoch uint64) []byte {
	mac := hmac.New(sha256.New, confirmKey)
	mac.Write(exchangeID)
	mac.Write([]byte(role))
	mac.Write([]byte(initiatorWG))
	mac.Write([]byte(responderWG))
	mac.Write([]byte(AlgorithmSuite))
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], epoch)
	mac.Write(ep[:])
	return mac.Sum(nil)
}

// ActivationMAC authenticates activation messages.
func ActivationMAC(activateKey []byte, exchangeID []byte, epoch uint64, mode string) []byte {
	mac := hmac.New(sha256.New, activateKey)
	mac.Write(exchangeID)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], epoch)
	mac.Write(ep[:])
	mac.Write([]byte(mode))
	return mac.Sum(nil)
}

// MessageMAC authenticates protocol messages with the session MAC key.
func MessageMAC(macKey []byte, msgType byte, body []byte) []byte {
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte{msgType})
	mac.Write(body)
	return mac.Sum(nil)
}

func EqualMAC(a, b []byte) bool {
	return hmac.Equal(a, b)
}

// SelectInitiator returns true if localWGPK should initiate (lexicographically smaller).
func SelectInitiator(localWGPK, peerWGPK string) bool {
	return localWGPK < peerWGPK
}

// ValidatePeerIdentities ensures claimed identities match expected ordered pair.
func ValidatePeerIdentities(initWG, respWG, expectedLocal, expectedPeer string, localIsInitiator bool) error {
	if localIsInitiator {
		if initWG != expectedLocal || respWG != expectedPeer {
			return fmt.Errorf("pqc: identity mismatch as initiator")
		}
	} else {
		if initWG != expectedPeer || respWG != expectedLocal {
			return fmt.Errorf("pqc: identity mismatch as responder")
		}
	}
	return nil
}

const (
	replaySeenTTL = 5 * time.Minute
	replaySeenMax = 10000
)

// ReplaySeen tracks exchange IDs to reject duplicates within a process.
type ReplaySeen struct {
	mu   sync.Mutex
	seen map[string]time.Time
	ttl  time.Duration
	max  int
	now  func() time.Time
}

func NewReplaySeen() *ReplaySeen {
	return &ReplaySeen{
		seen: make(map[string]time.Time),
		ttl:  replaySeenTTL,
		max:  replaySeenMax,
		now:  time.Now,
	}
}

func (r *ReplaySeen) CheckAndRemember(id []byte) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.expireLocked(now)
	key := string(id)
	if _, ok := r.seen[key]; ok {
		return errors.New("pqc: replayed exchange id")
	}
	if r.max > 0 && len(r.seen) >= r.max {
		r.evictOldestLocked()
	}
	r.seen[key] = now
	return nil
}

func (r *ReplaySeen) expireLocked(now time.Time) {
	if r.ttl <= 0 {
		return
	}
	for key, seenAt := range r.seen {
		if now.Sub(seenAt) > r.ttl {
			delete(r.seen, key)
		}
	}
}

func (r *ReplaySeen) evictOldestLocked() {
	var oldestKey string
	var oldestAt time.Time
	first := true
	for key, seenAt := range r.seen {
		if first || seenAt.Before(oldestAt) {
			oldestKey = key
			oldestAt = seenAt
			first = false
		}
	}
	if !first {
		delete(r.seen, oldestKey)
	}
}

func SameBytes(a, b []byte) bool {
	return bytes.Equal(a, b)
}
