package functions

import (
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gravitl/netclient/auth"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/gravitl/netmaker/scope"
	"github.com/stretchr/testify/assert"
)

type hostUpdateTransport func(*http.Request) (*http.Response, error)

func (send hostUpdateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return send(req)
}

func TestHostUpdateWithServerTimeout(t *testing.T) {
	const timeout = time.Second
	client := ncutils.GetClient(ncutils.ClientConfig{Timeout: timeout}).HTTPClient
	transport := client.Transport
	previous := *config.Netclient()
	provider, load := auth.UserTokenProvider, auth.EnsureUserSessionLoaded
	prepare := prepareHostUpdate
	t.Cleanup(func() {
		client.Transport = transport
		auth.UserTokenProvider, auth.EnsureUserSessionLoaded = provider, load
		prepareHostUpdate = prepare
		config.UpdateNetclient(previous)
	})
	server := &config.Server{}
	server.API = "example.com"
	initial := schema.Host{OwnerUsername: "user"}
	initial.ID[0] = 1
	current := initial
	current.ID[0] = 2
	current.Name, current.TenantID = "updated", "one"
	auth.EnsureUserSessionLoaded = nil
	auth.UserTokenProvider = func() string {
		config.UpdateNetclient(config.Config{Host: current})
		return "test"
	}
	prepareHostUpdate = func(update models.HostUpdate) models.HostUpdate {
		config.UpdateNetclient(config.Config{})
		return update
	}
	sent := 0
	client.Transport = hostUpdateTransport(func(req *http.Request) (*http.Response, error) {
		sent++
		defer req.Body.Close()
		var body models.HostUpdate
		assert.NoError(t, json.NewDecoder(req.Body).Decode(&body))
		assert.Equal(t, http.MethodPut, req.Method)
		assert.Equal(t, "Bearer test", req.Header.Get("Authorization"))
		assert.Equal(t, "/api/v1/fallback/host/"+current.ID.String(), req.URL.Path)
		assert.Equal(t, current.ID.String(), req.Header.Get(auth.DeviceHostIDHeader))
		assert.Equal(t, current.TenantID, req.Header.Get(scope.HeaderTenantID))
		assert.Equal(t, current.ID, body.Host.ID)
		assert.Equal(t, current.TenantID, body.Host.TenantID)
		assert.Equal(t, current.Name, body.Host.Name)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	config.UpdateNetclient(config.Config{Host: initial})
	assert.NoError(t, hostUpdateWithServerTimeout(server, models.HostUpdate{}, timeout))
	assert.Equal(t, 1, sent)

	// Exercise both snapshot reads against a writer without changing the expected request.
	config.UpdateNetclient(config.Config{Host: current})
	auth.UserTokenProvider = func() string { return "test" }
	prepareHostUpdate = func(update models.HostUpdate) models.HostUpdate { return update }
	updates, done := make(chan struct{}, 1), make(chan struct{})
	go func() {
		for range updates {
			config.SetNetclientServerContext(current.ID, current.TenantID)
			done <- struct{}{}
		}
	}()
	for range 32 {
		updates <- struct{}{}
		assert.NoError(t, hostUpdateWithServerTimeout(server, models.HostUpdate{}, timeout))
		<-done
	}
	close(updates)
	assert.Equal(t, 33, sent)
}

func TestPublishHostUpdateSnapshot(t *testing.T) {
	defer config.UpdateNetclient(*config.Netclient())
	prepare, send := prepareHostUpdate, publishHostMessage
	t.Cleanup(func() { prepareHostUpdate, publishHostMessage = prepare, send })
	var first, next config.Config
	first.ID[0], next.ID[0] = 1, 2
	config.UpdateNetclient(first)
	sent := 0
	prepareHostUpdate = func(update models.HostUpdate) models.HostUpdate {
		if sent == 0 {
			config.UpdateNetclient(next)
		}
		return update
	}
	publishHostMessage = func(server, topic string, data []byte, qos byte) error {
		sent++
		var body models.HostUpdate
		assert.NoError(t, json.Unmarshal(data, &body))
		if sent == 1 {
			assert.Equal(t, first.ID, body.Host.ID)
		}
		assert.Equal(t, "host/serverupdate/example.com/"+body.Host.ID.String(), topic)
		return nil
	}
	assert.NoError(t, PublishHostUpdate("example.com", models.UpdateHost))
	updates, done := make(chan struct{}, 1), make(chan struct{})
	go func() {
		for range updates {
			config.UpdateNetclient(first)
			done <- struct{}{}
		}
	}()
	for range 100 {
		updates <- struct{}{}
		assert.NoError(t, PublishHostUpdate("example.com", models.UpdateHost))
		<-done
	}
	close(updates)
	assert.Equal(t, 101, sent)
}

func TestRestoreHostProbe(t *testing.T) {
	defer config.UpdateNetclient(*config.Netclient())
	ip4, ip6 := config.HostPublicIP, config.HostPublicIP6
	write := writeProbeConfig
	t.Cleanup(func() {
		config.HostPublicIP, config.HostPublicIP6 = ip4, ip6
		writeProbeConfig = write
	})
	before := schema.Host{EndpointIP: net.ParseIP("192.0.2.1"), EndpointIPv6: net.ParseIP("2001:db8::1")}
	probe := schema.Host{EndpointIP: net.ParseIP("192.0.2.2"), EndpointIPv6: net.ParseIP("2001:db8::2")}
	prev4, prev6 := net.ParseIP("192.0.2.4"), net.ParseIP("2001:db8::4")
	check := func(current, want schema.Host, cache4, cache6 net.IP, writes int) {
		t.Helper()
		config.UpdateNetclient(config.Config{Host: current})
		config.HostPublicIP, config.HostPublicIP6 = probe.EndpointIP, probe.EndpointIPv6
		saved := 0
		writeProbeConfig = func() error {
			saved++
			assert.Equal(t, want, config.HostSnapshot())
			return nil
		}
		restorePublicIPProbe(before, probe.EndpointIP, probe.EndpointIPv6, prev4, prev6)
		assert.Equal(t, writes, saved)
		assert.Equal(t, want, config.HostSnapshot())
		assert.Equal(t, cache4, config.HostPublicIP)
		assert.Equal(t, cache6, config.HostPublicIP6)
	}
	check(probe, before, prev4, prev6, 1)
	check(before, before, prev4, prev6, 0)
	current, want := probe, before
	current.EndpointIPv6 = net.ParseIP("2001:db8::3")
	want.EndpointIPv6 = current.EndpointIPv6
	check(current, want, prev4, prev6, 1)
	current, want = probe, before
	current.EndpointIP = net.ParseIP("192.0.2.3")
	want.EndpointIP = current.EndpointIP
	check(current, want, prev4, prev6, 1)
	other := probe
	other.ID[0] = 1
	check(other, other, probe.EndpointIP, probe.EndpointIPv6, 0)
	probe.IsStatic = true
	check(probe, probe, prev4, prev6, 0)
}
