package mqctrl

import "testing"

func TestTopicHelpers(t *testing.T) {
	if got := topicTail("peers/host/abc/api.example.com"); got != "api.example.com" {
		t.Fatalf("topicTail peers: %q", got)
	}
	if got := topicTail("host/update/abc/api.example.com"); got != "api.example.com" {
		t.Fatalf("topicTail host: %q", got)
	}
	if got := topicPart("node/update/netmaker/node-id", 2); got != "netmaker" {
		t.Fatalf("node network: %q", got)
	}
	if got := topicPart("host/dns/sync/netmaker/api.example.com", 3); got != "netmaker" {
		t.Fatalf("dns network: %q", got)
	}
}
