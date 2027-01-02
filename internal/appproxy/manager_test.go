package appproxy

import (
	"net"
	"testing"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	proxy "github.com/gravitl/proxy/appproxy"
)

func TestResolveMissWithoutRuntime(t *testing.T) {
	StopAll()
	res, err := Resolve("example.com", proxy.RecordA)
	if err != nil || res.Kind != proxy.ResolveMiss {
		t.Fatalf("miss: %+v %v", res, err)
	}
}

func TestNeedsUserspaceAfterStop(t *testing.T) {
	StopAll()
	if NeedsUserspaceWG() {
		t.Fatal("no consumer should keep kernel/userspace unchanged")
	}
}

func TestPoolAvailableRejectsOverlayOverlap(t *testing.T) {
	_, ipnet, _ := net.ParseCIDR("198.19.240.0/24")
	node := config.Node{}
	node.Network = "n"
	node.NetworkRange = *ipnet
	if poolAvailable(node) {
		t.Fatal("overlapping overlay must block reservation")
	}
}

func TestAssignmentsCopy(t *testing.T) {
	SetAssignments([]models.AppProxyAssignment{{ID: "a", Network: "n", Domains: []string{"api.example"}}})
	got := Assignments()
	if len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("%+v", got)
	}
	StopAll()
}

func TestGatewayOnlyDoesNotConsume(t *testing.T) {
	node := config.Node{}
	node.ID = uuid.MustParse("11111111-1111-1111-1111-111111111111")
	a := models.AppProxyAssignment{
		ID:      "a",
		Network: "n",
		Gateways: []models.AppProxyGateway{{
			NodeID: node.ID.String(),
		}},
	}
	if assignmentConsumes(a, node) {
		t.Fatal("gateway-only assignment must not force client role")
	}
	a.Consumer = true
	if !assignmentConsumes(a, node) {
		t.Fatal("dual-role assignment must consume")
	}
}

func TestMatchDomainsForConsumingAssignments(t *testing.T) {
	StopAll()
	t.Cleanup(func() {
		StopAll()
		config.DeleteNodes()
	})
	config.DeleteNodes()
	node := config.Node{}
	node.Network = "n"
	node.Connected = true
	node.ID = uuid.MustParse("11111111-1111-1111-1111-111111111111")
	config.UpdateNodeMap("n", node)

	SetAssignments([]models.AppProxyAssignment{{
		ID:       "a",
		Network:  "n",
		Consumer: true,
		Domains:  []string{"stripe.com", "api.stripe.com", "*.github.com", "API.Example.COM."},
	}})
	got := MatchDomains()
	want := []string{"api.example.com", "github.com", "stripe.com"}
	if len(got) != len(want) {
		t.Fatalf("MatchDomains() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("MatchDomains() = %v, want %v", got, want)
		}
	}

	SetAssignments([]models.AppProxyAssignment{{
		ID:      "gw",
		Network: "n",
		Domains: []string{"stripe.com"},
		Gateways: []models.AppProxyGateway{{
			NodeID: node.ID.String(),
		}},
	}})
	if got := MatchDomains(); len(got) != 0 {
		t.Fatalf("gateway-only MatchDomains() = %v, want empty", got)
	}
}

func TestOSMatchDomain(t *testing.T) {
	cases := map[string]string{
		"api.stripe.com": "api.stripe.com",
		"*.GitHub.com.":  "github.com",
		"  stripe.com  ": "stripe.com",
		"bad/domain":     "",
		"127.0.0.1":      "",
		"":               "",
		".":              "",
	}
	for in, want := range cases {
		if got := osMatchDomain(in); got != want {
			t.Fatalf("osMatchDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPoolAvailableRejectsVirtualRangeOverlap(t *testing.T) {
	node := config.Node{}
	node.Network = "n"
	node.EgressGatewayRanges = []string{"198.19.240.0/24"}
	if poolAvailable(node) {
		t.Fatal("overlapping virtual/egress range must block reservation")
	}
}
