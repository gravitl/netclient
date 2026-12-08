package metrics

import (
	"encoding/hex"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestApplyUAPIConfig(t *testing.T) {
	ClearPeerStats()
	defer ClearPeerStats()

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey()
	hexPub := hex.EncodeToString(pub[:])

	uapi := "" +
		"private_key=00\n" +
		"public_key=" + hexPub + "\n" +
		"rx_bytes=100\n" +
		"tx_bytes=200\n" +
		"last_handshake_time_sec=1700000000\n" +
		"last_handshake_time_nsec=5\n"

	ApplyUAPIConfig(uapi)
	stats := snapshotPeerStats()
	got, ok := stats[pub.String()]
	if !ok {
		t.Fatalf("missing peer %s in %#v", pub.String(), stats)
	}
	if got.ReceiveBytes != 100 || got.TransmitBytes != 200 {
		t.Fatalf("bytes rx=%d tx=%d", got.ReceiveBytes, got.TransmitBytes)
	}
	want := time.Unix(1700000000, 5)
	if !got.LastHandshake.Equal(want) {
		t.Fatalf("handshake=%v want %v", got.LastHandshake, want)
	}
}

func TestCollectWithoutWGCtrlUsesCache(t *testing.T) {
	ClearPeerStats()
	defer ClearPeerStats()

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().String()
	SetPeerStats([]PeerStat{{
		PublicKey:     pub,
		ReceiveBytes:  11,
		TransmitBytes: 22,
		LastHandshake: time.Now(),
	}})

	peers := loadWGPeers()
	if peers[pub].ReceiveBytes != 11 || peers[pub].TransmitBytes != 22 {
		t.Fatalf("unexpected peer stats: %+v", peers[pub])
	}
}
