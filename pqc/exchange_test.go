package pqc

import (
	"bufio"
	"net"
	"testing"
	"time"
)

func TestAKEOverPipe(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	initWG := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa="
	respWG := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb="
	replayI := NewReplaySeen()
	replayR := NewReplaySeen()
	caps := EncodeCapabilities(CapabilitiesPayload{
		Version: ProtocolVersion, Suite: AlgorithmSuite, Enabled: true,
		LocalWGPK: initWG, InstanceID: "i1",
	})

	errCh := make(chan error, 2)
	var initKeys, respKeys DerivedKeys

	go func() {
		// Responder side: write identity then handle
		_, _ = c2.Write([]byte(respWG))
		br := bufio.NewReader(c2)
		frame, err := ReadFrameFrom(br)
		if err != nil {
			errCh <- err
			return
		}
		conn := NewAcceptedConn(c2, br, respWG, initWG)
		_ = conn.WriteFrame(MsgCapabilities, EncodeCapabilities(CapabilitiesPayload{
			Version: ProtocolVersion, Suite: AlgorithmSuite, Enabled: true,
			LocalWGPK: respWG, InstanceID: "i2",
		}))
		if frame.Type == MsgCapabilities {
			frame, err = conn.ReadFrame()
			if err != nil {
				errCh <- err
				return
			}
		}
		keys, _, _, err := RunResponderExchange(conn, frame, respWG, initWG, caps, replayR)
		respKeys = keys
		errCh <- err
	}()

	go func() {
		time.Sleep(20 * time.Millisecond)
		br := bufio.NewReader(c1)
		// read identity hint
		got := make([]byte, len(respWG))
		if _, err := br.Read(got); err != nil {
			errCh <- err
			return
		}
		conn := NewAcceptedConn(c1, br, initWG, respWG)
		if err := conn.WriteFrame(MsgCapabilities, caps); err != nil {
			errCh <- err
			return
		}
		if _, err := conn.ReadFrame(); err != nil {
			errCh <- err
			return
		}
		keys, _, err := RunInitiatorExchange(conn, initWG, respWG, 1, caps, replayI)
		initKeys = keys
		errCh <- err
	}()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	if initKeys.PSK != respKeys.PSK {
		t.Fatal("PSK mismatch between peers")
	}
	if initKeys.MAC == initKeys.PSK {
		t.Fatal("mac must not equal psk")
	}
}

func TestAKEAsymmetricCapabilitiesTranscript(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	initWG := "ccccccccccccccccccccccccccccccccccccccccccc="
	respWG := "ddddddddddddddddddddddddddddddddddddddddddd="
	initCaps := EncodeCapabilities(CapabilitiesPayload{
		Version: ProtocolVersion, Suite: AlgorithmSuite, Enabled: true,
		LocalWGPK: initWG, InstanceID: "initiator-instance",
	})
	respCaps := EncodeCapabilities(CapabilitiesPayload{
		Version: ProtocolVersion, Suite: AlgorithmSuite, Enabled: true,
		LocalWGPK: respWG, InstanceID: "responder-instance",
	})

	errCh := make(chan error, 2)
	var initKeys, respKeys DerivedKeys

	go func() {
		_, _ = c2.Write([]byte(respWG))
		br := bufio.NewReader(c2)
		frame, err := ReadFrameFrom(br)
		if err != nil {
			errCh <- err
			return
		}
		conn := NewAcceptedConn(c2, br, respWG, initWG)
		if frame.Type != MsgCapabilities {
			errCh <- err
			return
		}
		transcriptCaps := append([]byte{}, frame.Payload...)
		_ = conn.WriteFrame(MsgCapabilities, respCaps)
		frame, err = conn.ReadFrame()
		if err != nil {
			errCh <- err
			return
		}
		keys, _, _, err := RunResponderExchange(conn, frame, respWG, initWG, transcriptCaps, NewReplaySeen())
		respKeys = keys
		errCh <- err
	}()

	go func() {
		time.Sleep(20 * time.Millisecond)
		br := bufio.NewReader(c1)
		got := make([]byte, len(respWG))
		if _, err := br.Read(got); err != nil {
			errCh <- err
			return
		}
		conn := NewAcceptedConn(c1, br, initWG, respWG)
		if err := conn.WriteFrame(MsgCapabilities, initCaps); err != nil {
			errCh <- err
			return
		}
		if _, err := conn.ReadFrame(); err != nil {
			errCh <- err
			return
		}
		keys, _, err := RunInitiatorExchange(conn, initWG, respWG, 1, initCaps, NewReplaySeen())
		initKeys = keys
		errCh <- err
	}()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	if initKeys.PSK != respKeys.PSK {
		t.Fatal("PSK mismatch with asymmetric capability LocalWGPK/InstanceID")
	}
}
