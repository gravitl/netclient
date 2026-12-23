//go:build darwin
// +build darwin

package firewall

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/stretchr/testify/assert"
)

func TestDarwinInboundDenyRules(t *testing.T) {
	rules := darwinInboundDenyRules("utun69", 51821)
	assert.Contains(t, rules, "block drop in on utun69 all")
	assert.Contains(t, rules, "pass in on utun69 proto tcp from any to any port 51821 keep state")
	assert.Contains(t, rules, "pass out on utun69 all keep state")
	assert.Equal(t, 1, strings.Count(rules, "block drop in"))
	assert.Equal(t, 1, strings.Count(rules, "pass in"))
	assert.Equal(t, 1, strings.Count(rules, "pass out"))
	blockAt := strings.Index(rules, "block drop in")
	metricsAt := strings.Index(rules, "pass in on utun69 proto tcp")
	assert.Greater(t, metricsAt, blockAt, "metrics allow must follow the inbound block (pf last-match-wins)")
}

func TestDarwinInboundDenyRulesCustomMetricsPort(t *testing.T) {
	rules := darwinInboundDenyRules("utun69", 51822)
	assert.Contains(t, rules, "pass in on utun69 proto tcp from any to any port 51822 keep state")
	assert.NotContains(t, rules, "port 51821")
}

func TestDarwinInboundDenyRulesFallsBackWhenPortUnset(t *testing.T) {
	rules := darwinInboundDenyRules("utun69", 0)
	assert.Contains(t, rules, "port 51821")
}

func TestDarwinInboundDenyRulesFallsBackWhenPortOutOfRange(t *testing.T) {
	tests := []struct {
		name        string
		metricsPort int
	}{
		{name: "above max tcp port", metricsPort: 70000},
		{name: "negative", metricsPort: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules := darwinInboundDenyRules("utun69", tt.metricsPort)
			assert.Contains(t, rules, "port 51821")
			assert.NotContains(t, rules, "port 70000")
		})
	}
}

func TestDarwinMetricsPort(t *testing.T) {
	const serverName = "darwin-metrics-port-test"
	previousServer := config.GetServer(serverName)
	previousCurrServer := config.CurrServer
	t.Cleanup(func() {
		config.CurrServer = previousCurrServer
		if previousServer == nil {
			config.DeleteServer(serverName)
			return
		}
		config.UpdateServer(serverName, *previousServer)
	})

	config.CurrServer = ""
	assert.Equal(t, darwinDefaultMetricsPort, darwinMetricsPort())

	tests := []struct {
		name        string
		metricsPort int
		want        int
	}{
		{name: "unset", metricsPort: 0, want: darwinDefaultMetricsPort},
		{name: "configured", metricsPort: 51822, want: 51822},
		{name: "above max tcp port", metricsPort: 70000, want: darwinDefaultMetricsPort},
	}
	config.CurrServer = serverName
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config.UpdateServer(serverName, config.Server{
				ServerConfig: models.ServerConfig{MetricsPort: tt.metricsPort},
			})
			assert.Equal(t, tt.want, darwinMetricsPort())
			rules := darwinInboundDenyRules("utun69", darwinMetricsPort())
			assert.Contains(t, rules, fmt.Sprintf("port %d", tt.want))
		})
	}
}
