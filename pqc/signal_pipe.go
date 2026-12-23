package pqc

import (
	"errors"
	"sync"
	"time"
)

const defaultSignalTimeout = 20 * time.Second

// SignalPipe is a FrameIO that sends PQ frames over the broker signal path.
type SignalPipe struct {
	peer    string
	send    func(Frame) error
	inbox   chan Frame
	timeout time.Duration
	closed  chan struct{}
	once    sync.Once
}

func NewSignalPipe(peer string, send func(Frame) error, timeout time.Duration) *SignalPipe {
	if timeout <= 0 {
		timeout = defaultSignalTimeout
	}
	return &SignalPipe{
		peer:    peer,
		send:    send,
		inbox:   make(chan Frame, 8),
		timeout: timeout,
		closed:  make(chan struct{}),
	}
}

func (p *SignalPipe) WriteFrame(msgType byte, payload []byte) error {
	if p == nil || p.send == nil {
		return errors.New("pqc: nil signal pipe")
	}
	return p.send(Frame{Type: msgType, Payload: append([]byte{}, payload...)})
}

func (p *SignalPipe) ReadFrame() (Frame, error) {
	if p == nil {
		return Frame{}, errors.New("pqc: nil signal pipe")
	}
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	select {
	case <-p.closed:
		return Frame{}, errors.New("pqc: signal pipe closed")
	case <-timer.C:
		return Frame{}, errors.New("pqc: signal read timeout")
	case frame := <-p.inbox:
		return frame, nil
	}
}

func (p *SignalPipe) Deliver(frame Frame) {
	if p == nil {
		return
	}
	select {
	case <-p.closed:
	case p.inbox <- frame:
	default:
	}
}

func (p *SignalPipe) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() { close(p.closed) })
}
