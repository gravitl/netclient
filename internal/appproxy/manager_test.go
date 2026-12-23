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

func TestPoolAvailableRejectsVirtualRangeOverlap(t *testing.T) {
	node := config.Node{}
	node.Network = "n"
	node.EgressGatewayRanges = []string{"198.19.240.0/24"}
	if poolAvailable(node) {
		t.Fatal("overlapping virtual/egress range must block reservation")
	}
}
