package pqc

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// RunInitiatorExchange performs the initiator side of the hybrid AKE over conn.
// Transcript binding uses a shared (role-neutral) encoding; roles are bound in confirm tags.
func RunInitiatorExchange(conn FrameIO, localWGPK, peerWGPK string, epoch uint64, caps []byte, replay *ReplaySeen) (DerivedKeys, []byte, error) {
	var zeroKeys DerivedKeys
	exchangeID := make([]byte, exchangeIDLen)
	if _, err := io.ReadFull(rand.Reader, exchangeID); err != nil {
		return zeroKeys, nil, err
	}
	if err := replay.CheckAndRemember(exchangeID); err != nil {
		return zeroKeys, nil, err
	}
	sk, err := GenerateXWingKeyPair()
	if err != nil {
		return zeroKeys, nil, err
	}
	defer sk.Zero()

	initPayload := EncodeExchangeInit(ExchangeInitPayload{
		ExchangeID:    exchangeID,
		InitiatorWGPK: localWGPK,
		ResponderWGPK: peerWGPK,
		XWingPK:       sk.PublicKey(),
		Epoch:         epoch,
	})
	if err := conn.WriteFrame(MsgExchangeInit, initPayload); err != nil {
		return zeroKeys, nil, err
	}
	respFrame, err := conn.ReadFrame()
	if err != nil {
		return zeroKeys, nil, err
	}
	if respFrame.Type != MsgExchangeResp {
		return zeroKeys, nil, fmt.Errorf("pqc: expected exchange resp, got %d", respFrame.Type)
	}
	resp, err := DecodeExchangeResp(respFrame.Payload)
	if err != nil {
		return zeroKeys, nil, err
	}
	if !SameBytes(resp.ExchangeID, exchangeID) {
		return zeroKeys, nil, errors.New("pqc: exchange id mismatch")
	}
	ss, err := XWingDecapsulate(sk, resp.Ciphertext)
	if err != nil {
		return zeroKeys, nil, err
	}
	defer zero(ss)

	transcript := CanonicalTranscript(TranscriptParts{
		Version:       ProtocolVersion,
		Suite:         AlgorithmSuite,
		ExchangeID:    exchangeID,
		InitiatorWGPK: localWGPK,
		ResponderWGPK: peerWGPK,
		LocalRole:     "",
		PeerXWingPK:   sk.PublicKey(),
		Ciphertext:    resp.Ciphertext,
		Capabilities:  caps,
		Epoch:         epoch,
	})
	keys, err := DeriveSessionKeys(ss, transcript)
	if err != nil {
		return zeroKeys, nil, err
	}
	want := ConfirmTag(keys.Confirm[:], exchangeID, RoleResponder, localWGPK, peerWGPK, epoch)
	if !EqualMAC(want, resp.ConfirmTag) {
		keys.Zero()
		return zeroKeys, nil, errors.New("pqc: responder confirm failed")
	}
	tag := ConfirmTag(keys.Confirm[:], exchangeID, RoleInitiator, localWGPK, peerWGPK, epoch)
	if err := conn.WriteFrame(MsgKeyConfirm, EncodeKeyConfirm(KeyConfirmPayload{
		ExchangeID: exchangeID,
		Role:       RoleInitiator,
		Tag:        tag,
	})); err != nil {
		keys.Zero()
		return zeroKeys, nil, err
	}
	return keys, exchangeID, nil
}

// RunResponderExchange performs the responder side given an already-read init frame.
func RunResponderExchange(conn FrameIO, initFrame Frame, localWGPK, peerWGPK string, caps []byte, replay *ReplaySeen) (DerivedKeys, []byte, uint64, error) {
	var zeroKeys DerivedKeys
	if initFrame.Type != MsgExchangeInit {
		return zeroKeys, nil, 0, errors.New("pqc: expected exchange init")
	}
	initMsg, err := DecodeExchangeInit(initFrame.Payload)
	if err != nil {
		return zeroKeys, nil, 0, err
	}
	if initMsg.InitiatorWGPK != peerWGPK || initMsg.ResponderWGPK != localWGPK {
		return zeroKeys, nil, 0, errors.New("pqc: wg identity binding failed")
	}
	if err := replay.CheckAndRemember(initMsg.ExchangeID); err != nil {
		return zeroKeys, nil, 0, err
	}
	if len(initMsg.XWingPK) != xwingPKSize {
		return zeroKeys, nil, 0, errors.New("pqc: bad xwing pk")
	}

	ss, ct, err := XWingEncapsulate(initMsg.XWingPK)
	if err != nil {
		return zeroKeys, nil, 0, err
	}
	defer zero(ss)

	transcript := CanonicalTranscript(TranscriptParts{
		Version:       ProtocolVersion,
		Suite:         AlgorithmSuite,
		ExchangeID:    initMsg.ExchangeID,
		InitiatorWGPK: initMsg.InitiatorWGPK,
		ResponderWGPK: initMsg.ResponderWGPK,
		LocalRole:     "",
		PeerXWingPK:   initMsg.XWingPK,
		Ciphertext:    ct,
		Capabilities:  caps,
		Epoch:         initMsg.Epoch,
	})
	keys, err := DeriveSessionKeys(ss, transcript)
	if err != nil {
		return zeroKeys, nil, 0, err
	}

	confirm := ConfirmTag(keys.Confirm[:], initMsg.ExchangeID, RoleResponder, initMsg.InitiatorWGPK, initMsg.ResponderWGPK, initMsg.Epoch)
	if err := conn.WriteFrame(MsgExchangeResp, EncodeExchangeResp(ExchangeRespPayload{
		ExchangeID: initMsg.ExchangeID,
		Ciphertext: ct,
		ConfirmTag: confirm,
	})); err != nil {
		keys.Zero()
		return zeroKeys, nil, 0, err
	}

	confFrame, err := conn.ReadFrame()
	if err != nil {
		keys.Zero()
		return zeroKeys, nil, 0, err
	}
	if confFrame.Type != MsgKeyConfirm {
		keys.Zero()
		return zeroKeys, nil, 0, errors.New("pqc: expected key confirm")
	}
	conf, err := DecodeKeyConfirm(confFrame.Payload)
	if err != nil {
		keys.Zero()
		return zeroKeys, nil, 0, err
	}
	want := ConfirmTag(keys.Confirm[:], initMsg.ExchangeID, RoleInitiator, initMsg.InitiatorWGPK, initMsg.ResponderWGPK, initMsg.Epoch)
	if !EqualMAC(want, conf.Tag) {
		keys.Zero()
		return zeroKeys, nil, 0, errors.New("pqc: initiator confirm failed")
	}
	return keys, append([]byte{}, initMsg.ExchangeID...), initMsg.Epoch, nil
}
