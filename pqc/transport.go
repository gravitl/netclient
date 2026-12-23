package pqc

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/exp/slog"
)

const (
	defaultPQTimeout = 10 * time.Second
	// How long the metrics listener waits after writing the identity hint for a
	// PQ magic prefix. Keep short so legacy endpoint probes are not delayed.
	identityReadWait = 500 * time.Millisecond
)

// FrameIO is a framed PQ transport. Metrics TCP and broker signals both implement it.
type FrameIO interface {
	WriteFrame(msgType byte, payload []byte) error
	ReadFrame() (Frame, error)
}

// Conn is a metrics-TCP connection used for PQ framing after legacy identity write.
type Conn struct {
	Raw       net.Conn
	PeerWGPK  string // expected peer identity from legacy write
	LocalWGPK string
	br        *bufio.Reader
}

// NewAcceptedConn wraps an already-accepted metrics connection after legacy identity write.
func NewAcceptedConn(raw net.Conn, br *bufio.Reader, localWGPK, peerWGPK string) *Conn {
	return &Conn{Raw: raw, br: br, LocalWGPK: localWGPK, PeerWGPK: peerWGPK}
}

// DialMetrics opens TCP to peer overlay:port, reads legacy identity hint, verifies it.
func DialMetrics(overlayIP net.IP, port int, expectedPeerWGPK, localWGPK string, timeout time.Duration) (*Conn, error) {
	if timeout <= 0 {
		timeout = defaultPQTimeout
	}
	addr := net.JoinHostPort(overlayIP.String(), fmt.Sprintf("%d", port))
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(c)
	// Legacy server writes pubkey without trailing newline sometimes; read until
	// we have the expected key or timeout. Prefer ReadString if newline present.
	ident, err := readIdentityHint(br, expectedPeerWGPK)
	if err != nil {
		c.Close()
		return nil, err
	}
	if ident != expectedPeerWGPK && ident != "PONG" {
		c.Close()
		return nil, fmt.Errorf("pqc: identity hint mismatch got %q want %q", ident, expectedPeerWGPK)
	}
	return &Conn{Raw: c, PeerWGPK: expectedPeerWGPK, LocalWGPK: localWGPK, br: br}, nil
}

func readIdentityHint(br *bufio.Reader, expected string) (string, error) {
	// Legacy metrics server writes the WireGuard public key with no trailing
	// newline. Do NOT Peek for more bytes than the key — that blocks until the
	// deadline while the server is waiting for PQ magic, and both sides time out.
	if expected != "" && expected != "PONG" {
		got := make([]byte, len(expected))
		if _, err := io.ReadFull(br, got); err != nil {
			return "", err
		}
		return string(got), nil
	}
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		rest, _ := io.ReadAll(io.LimitReader(br, 128))
		line = string(rest)
		if line == "" {
			return "", err
		}
	}
	line = strings.TrimSpace(line)
	parts := strings.Split(line, "|")
	if len(parts) > 0 {
		return parts[0], nil
	}
	return line, nil
}

// WriteFrame sends a framed PQ message.
func (c *Conn) WriteFrame(msgType byte, payload []byte) error {
	frame, err := EncodeFrame(msgType, payload)
	if err != nil {
		return err
	}
	_, err = c.Raw.Write(frame)
	return err
}

// ReadFrame reads one framed PQ message.
func (c *Conn) ReadFrame() (Frame, error) {
	hdr := make([]byte, len(Magic)+1+4)
	if _, err := io.ReadFull(c.br, hdr); err != nil {
		return Frame{}, err
	}
	if string(hdr[:len(Magic)]) != Magic {
		return Frame{}, errors.New("pqc: bad magic on read")
	}
	msgType := hdr[len(Magic)]
	n := binary.BigEndian.Uint32(hdr[len(Magic)+1:])
	if n > maxFrameSize {
		return Frame{}, errors.New("pqc: frame too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return Frame{}, err
	}
	return Frame{Type: msgType, Payload: payload}, nil
}

func (c *Conn) Close() error {
	if c == nil || c.Raw == nil {
		return nil
	}
	return c.Raw.Close()
}

// ServeLegacyThenPQ writes the legacy identity hint then optionally handles PQ frames.
func ServeLegacyThenPQ(conn net.Conn, localWGPK string, idle time.Duration, handle func(net.Conn, *bufio.Reader) error) {
	defer conn.Close()
	_, _ = conn.Write([]byte(localWGPK))
	if handle == nil {
		return
	}
	if idle <= 0 {
		idle = identityReadWait
	}
	_ = conn.SetReadDeadline(time.Now().Add(idle))
	br := bufio.NewReader(conn)
	// Peek for PQ magic; if not present, treat as legacy and return.
	b, err := br.Peek(len(Magic))
	if err != nil {
		return
	}
	if string(b) != Magic {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(defaultPQTimeout))
	if err := handle(conn, br); err != nil {
		slog.Debug("[pqc] ServeLegacyThenPQ handle err", "err", err)
	}
}

// ReadFrameFrom reads a frame using a bufio.Reader already positioned at magic.
func ReadFrameFrom(br *bufio.Reader) (Frame, error) {
	hdr := make([]byte, len(Magic)+1+4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return Frame{}, err
	}
	if string(hdr[:len(Magic)]) != Magic {
		return Frame{}, errors.New("pqc: bad magic")
	}
	msgType := hdr[len(Magic)]
	n := binary.BigEndian.Uint32(hdr[len(Magic)+1:])
	if n > maxFrameSize {
		return Frame{}, errors.New("pqc: frame too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return Frame{}, err
	}
	return Frame{Type: msgType, Payload: payload}, nil
}

// WriteFrameTo writes a frame to a raw conn.
func WriteFrameTo(w io.Writer, msgType byte, payload []byte) error {
	frame, err := EncodeFrame(msgType, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}
