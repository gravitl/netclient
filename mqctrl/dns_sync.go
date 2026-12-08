package mqctrl

import (
	"encoding/json"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

// handleDNSSync handles host/dns/sync/<network>/<server>.
// Desktop applies these via a local DNS daemon (dns.SyncDNS). The portable
// runtime has no DNS process — mesh DNS nameserver IPs still arrive on
// peers/host ServerConfig.DnsNameservers. We acknowledge receipt so the topic
// is not silently dropped.
func (c *Controller) handleDNSSync(_ mqtt.Client, msg mqtt.Message) {
	if len(msg.Payload()) == 0 {
		return
	}
	network := topicPart(msg.Topic(), 3) // host/dns/sync/<network>/<server>
	var dnsEntries []models.DNSEntry
	if err := json.Unmarshal(msg.Payload(), &dnsEntries); err != nil {
		slog.Error("mqctrl: unmarshal DNS sync", "error", err)
		c.emitError(err.Error())
		return
	}
	slog.Info("mqctrl: DNS sync received",
		"network", network,
		"entries", len(dnsEntries),
		"note", "portable runtime has no local DNS daemon; nameservers come via peer updates")
}
