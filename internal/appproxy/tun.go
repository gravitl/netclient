package appproxy

import (
	"os"

	proxy "github.com/gravitl/proxy/appproxy"
	"golang.org/x/exp/slog"
	"golang.zx2c4.com/wireguard/tun"
)

const tunOffset = 16 // wireguard-go MessageTransportHeaderSize

type interceptTUN struct {
	tun.Device
}

// WrapTUN intercepts synthetic destinations on the existing userspace TUN.
func WrapTUN(dev tun.Device) tun.Device {
	if dev == nil {
		return nil
	}
	slog.Debug("appproxy wrapping userspace TUN for synthetic intercept")
	startReplyWriter(dev)
	return &interceptTUN{Device: dev}
}

func (d *interceptTUN) File() *os.File { return d.Device.File() }

func (d *interceptTUN) Read(buf []byte, offset int) (int, error) {
	for {
		n, err := d.Device.Read(buf, offset)
		if err != nil {
			return n, err
		}
		if n <= 0 || offset+n > len(buf) {
			return n, nil
		}
		pkt := buf[offset : offset+n]
		switch decision := InjectPacket(pkt); decision {
		case proxy.PacketPassThrough:
			return n, nil
		default:
			slog.Debug("appproxy tun packet", "decision", decision, "len", n)
			// Consumed or dropped synthetic packets stay off the WireGuard path.
			continue
		}
	}
}

func (d *interceptTUN) Write(buf []byte, offset int) (int, error) {
	return d.Device.Write(buf, offset)
}
