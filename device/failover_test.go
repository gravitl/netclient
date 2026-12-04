package device

import (
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
)

func TestDesiredWantsIGW(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	if !DesiredWantsIGW("u", "t") {
		// empty desired — ok
	}
	_ = config.SetDesiredExitNode("u", "t", "net", "eg1")
	if !DesiredWantsIGW("u", "t") {
		t.Fatal("expected want igw after SetDesiredExitNode")
	}
	_ = config.ClearDesiredExitNode("u", "t")
	_ = config.SetDesiredAutoExitNode("u", "t", "net", "eg2")
	if !DesiredWantsIGW("u", "t") {
		t.Fatal("expected want igw after SetDesiredAutoExitNode")
	}
}

func TestPickNearestWithExclude(t *testing.T) {
	nodes := []models.DeviceExitNode{
		{EgressID: "a", Status: true, LatencyMs: 50},
		{EgressID: "b", Status: true, LatencyMs: 10},
		{EgressID: "c", Status: false, LatencyMs: 1},
	}
	pick, ok := PickNearestAvailableExitNode(nodes, map[string]struct{}{"b": {}})
	if !ok || pick.EgressID != "a" {
		t.Fatalf("got %#v ok=%v", pick, ok)
	}
}

func TestApplyOverlayProbe(t *testing.T) {
	n := models.DeviceExitNode{Status: true}
	applyOverlayProbe(&n, true, 12, true)
	if !n.Status || n.LatencyMs != 12 {
		t.Fatalf("ok probe: %#v", n)
	}
	applyOverlayProbe(&n, false, 0, true)
	if n.Status {
		t.Fatal("decisive miss should mark down")
	}
}
