package agent

import (
	"context"
	"testing"
	"time"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/nmclient"
	"github.com/gravitl/netmaker/models"
)

type nopHandler struct{}

func (nopHandler) OnPeerUpdate(nmclient.PeerUpdateResult)                       {}
func (nopHandler) OnPullApplied(models.HostPull, nmclient.ApplyPullResult)      {}
func (nopHandler) OnSessionEnded(string)                                        {}
func (nopHandler) OnError(string)                                               {}

func TestRuntimeStartStopWithoutMQTT(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	_, _ = config.ReadNetclientConfig()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var r Runtime
	err := r.Start(ctx, Options{
		Handler:            nopHandler{},
		EnableMQTT:         false,
		BrokerConnected:    func() bool { return true },
		EnableFallbackPull: true,
		EnableCheckIn:      false,
		EnableMetrics:      false,
		EnableIGWHealth:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Running() {
		t.Fatal("expected running")
	}
	time.Sleep(20 * time.Millisecond)
	r.Stop()
	if r.Running() {
		t.Fatal("expected stopped")
	}
}

func TestRuntimeStartIdempotent(t *testing.T) {
	dir := t.TempDir()
	config.SetRootPath(dir)
	_, _ = config.ReadNetclientConfig()

	var r Runtime
	opts := Options{
		Handler:         nopHandler{},
		EnableMQTT:      false,
		BrokerConnected: func() bool { return true },
	}
	if err := r.Start(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	r.Stop()
}
