package functions

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/schema"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRegisterSendsOnlyTheHost(t *testing.T) {
	// The client that SendRequest uses.
	client := ncutils.GetClient(ncutils.ClientConfig{RetryMax: 3, Timeout: 15 * time.Second, RetryWaitMin: 5 * time.Second, RetryWaitMax: 10 * time.Second}).HTTPClient
	netclient := config.Netclient()
	old, oldTransport := *netclient, client.Transport
	t.Cleanup(func() { *netclient, client.Transport = old, oldTransport })
	var body string
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		data, err := io.ReadAll(r.Body)
		body = string(data)
		// Not a register response: Register returns before it restarts the daemon.
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("-"))}, err
	})

	host := schema.Host{ID: uuid.New(), Name: "host", HostPass: "pass"}
	*netclient = config.Config{Host: host, TrafficKeyPrivate: []byte("private")}
	require.Error(t, Register(base64.StdEncoding.EncodeToString([]byte(`{"server":"192.0.2.1"}`))))

	// The server decodes a schema.Host; any other field is one it has no use for.
	var sent schema.Host
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(&sent))
	require.Equal(t, host.ID, sent.ID)
}
