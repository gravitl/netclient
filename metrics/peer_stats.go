package metrics

import (
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// PeerStat is userspace WireGuard peer traffic/handshake state (e.g. from
// WireGuardKit getRuntimeConfiguration UAPI). Keys are base64 public keys.
type PeerStat struct {
	PublicKey     string
	ReceiveBytes  int64
	TransmitBytes int64
	LastHandshake time.Time
}

var (
	peerStatsMu sync.RWMutex
	peerStats   = map[string]PeerStat{}
)

// SetPeerStats replaces the cached userspace peer stats used when wgctrl is
// unavailable (mobile Packet Tunnel / WireGuardKit).
func SetPeerStats(stats []PeerStat) {
	peerStatsMu.Lock()
	defer peerStatsMu.Unlock()
	peerStats = make(map[string]PeerStat, len(stats))
	for _, s := range stats {
		if s.PublicKey == "" {
			continue
		}
		peerStats[s.PublicKey] = s
	}
}

// ClearPeerStats drops the userspace peer stats cache.
func ClearPeerStats() {
	peerStatsMu.Lock()
	defer peerStatsMu.Unlock()
	peerStats = map[string]PeerStat{}
}

func snapshotPeerStats() map[string]PeerStat {
	peerStatsMu.RLock()
	defer peerStatsMu.RUnlock()
	out := make(map[string]PeerStat, len(peerStats))
	for k, v := range peerStats {
		out[k] = v
	}
	return out
}

// ApplyUAPIConfig parses a WireGuard UAPI dump (as returned by wgGetConfig /
// WireGuardKit getRuntimeConfiguration) into the peer stats cache.
// public_key lines are hex; cache keys are stored as base64 to match peer maps.
func ApplyUAPIConfig(uapi string) {
	if strings.TrimSpace(uapi) == "" {
		return
	}
	type pending struct {
		stat   PeerStat
		hsSec  int64
		hsNsec int64
		hasKey bool
	}
	var (
		stats []PeerStat
		cur   pending
	)
	flush := func() {
		if !cur.hasKey || cur.stat.PublicKey == "" {
			cur = pending{}
			return
		}
		if cur.hsSec > 0 || cur.hsNsec > 0 {
			cur.stat.LastHandshake = time.Unix(cur.hsSec, cur.hsNsec)
		}
		stats = append(stats, cur.stat)
		cur = pending{}
	}
	for _, line := range strings.Split(uapi, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			flush()
			cur.hasKey = true
			if pk, err := hexKeyToBase64(val); err == nil {
				cur.stat.PublicKey = pk
			}
		case "rx_bytes":
			if cur.hasKey {
				cur.stat.ReceiveBytes, _ = strconv.ParseInt(val, 10, 64)
			}
		case "tx_bytes":
			if cur.hasKey {
				cur.stat.TransmitBytes, _ = strconv.ParseInt(val, 10, 64)
			}
		case "last_handshake_time_sec":
			if cur.hasKey {
				cur.hsSec, _ = strconv.ParseInt(val, 10, 64)
			}
		case "last_handshake_time_nsec":
			if cur.hasKey {
				cur.hsNsec, _ = strconv.ParseInt(val, 10, 64)
			}
		}
	}
	flush()
	SetPeerStats(stats)
}

func hexKeyToBase64(hexKey string) (string, error) {
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return "", err
	}
	key, err := wgtypes.NewKey(b)
	if err != nil {
		return "", err
	}
	return key.String(), nil
}

func peerStatAsWG(stat PeerStat) wgtypes.Peer {
	return wgtypes.Peer{
		ReceiveBytes:      stat.ReceiveBytes,
		TransmitBytes:     stat.TransmitBytes,
		LastHandshakeTime: stat.LastHandshake,
	}
}
