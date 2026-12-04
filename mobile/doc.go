// Package mobile is the gomobile-bindable Netclient SDK for Android and iOS.
//
// See README.md in this directory for architecture, components, app flow, and TODOs.
//
// Bind with:
//
//	gomobile bind -o netclient.aar github.com/gravitl/netclient/mobile
//	gomobile bind -target=ios -o Netclient.xcframework github.com/gravitl/netclient/mobile
//
// The SDK manages Netmaker enrollment, user-session device APIs (same /api/v1/device
// contract as desktop), config sync (Pull + MQTT peer updates), desired restore,
// exit latency/failover, and connection state. Native VpnService /
// NEPacketTunnelProvider apply the emitted TunnelConfig and own the WireGuard datapath.
package mobile
