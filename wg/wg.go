// Package wg manages the node's WireGuard interface: the device itself
// (kernel module or wireguard-go), its peers, its address and the routes to
// remote network slices.
package wg

import (
	"net/netip"
	"time"
)

// PeerConfig is one WireGuard peer as the agent wants it.
type PeerConfig struct {
	ID         string
	PublicKey  string
	Endpoint   string
	Keepalive  time.Duration
	AllowedIPs []netip.Prefix
}

// Config is the full desired state of the interface.
type Config struct {
	PrivateKey string
	ListenPort int
	// Address is this node's mesh address with the mesh prefix length,
	// e.g. 100.96.0.1/16.
	Address netip.Prefix
	Peers   []PeerConfig
	// Routes are prefixes routed through the interface (remote slices).
	Routes []Route
}

// Route sends Dst through the interface. Src, when valid, is the preferred
// source address for traffic the node itself sends there: the node's own
// gateway in the same private network, so replies come back over the
// private network instead of the container's default route.
type Route struct {
	Dst netip.Prefix
	Src netip.Addr
}

// PeerStatus is the live state of one peer.
type PeerStatus struct {
	PublicKey     string    `json:"public_key"`
	Endpoint      string    `json:"endpoint,omitempty"`
	LastHandshake time.Time `json:"last_handshake"`
	ReceiveBytes  int64     `json:"rx_bytes"`
	TransmitBytes int64     `json:"tx_bytes"`
	AllowedIPs    []string  `json:"allowed_ips"`
}

// Tunnel is the node's WireGuard interface.
type Tunnel interface {
	// Name of the network interface.
	Name() string
	// Mode is "kernel" or "userspace".
	Mode() string
	// Apply reconciles peers, address and routes.
	Apply(Config) error
	// Status reports the live peers.
	Status() ([]PeerStatus, error)
	// Close removes the interface.
	Close() error
}
