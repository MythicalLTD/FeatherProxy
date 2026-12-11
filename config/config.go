// Package config loads /etc/featherproxy/config.yml.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/creasty/defaults"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gopkg.in/yaml.v3"
)

// DefaultLocation is where the agent looks for its configuration.
const DefaultLocation = "/etc/featherproxy/config.yml"

// Configuration is the on-disk agent configuration. Everything that changes
// at runtime (peers, networks, members, proxies) comes from the panel as a
// topology document instead.
type Configuration struct {
	// NodeID is this node's id as the panel knows it.
	NodeID string `yaml:"node_id"`
	Debug  bool   `default:"false" yaml:"debug"`

	API       APIConfiguration       `yaml:"api"`
	WireGuard WireGuardConfiguration `yaml:"wireguard"`
	Docker    DockerConfiguration    `yaml:"docker"`
	DNS       DNSConfiguration       `yaml:"dns"`
	System    SystemConfiguration    `yaml:"system"`
	Panel     PanelConfiguration     `yaml:"panel"`

	path string
}

// APIConfiguration is the authenticated HTTP API used by the panel and by
// FeatherWings on the same node.
type APIConfiguration struct {
	Host string `default:"127.0.0.1" yaml:"host"`
	Port int    `default:"8443" yaml:"port"`
	// Token is the static bearer token. Generated on first start if empty.
	Token string `yaml:"token"`
	// JWTSecret, when set, also accepts HS256 tokens signed by the panel.
	JWTSecret string `yaml:"jwt_secret"`
	SSL       struct {
		Enabled  bool   `default:"false" yaml:"enabled"`
		CertFile string `yaml:"cert"`
		KeyFile  string `yaml:"key"`
	} `yaml:"ssl"`
	// MetricsPublic serves /metrics without a token.
	MetricsPublic bool `default:"false" yaml:"metrics_public"`
}

// WireGuardConfiguration controls the node-to-node tunnel.
type WireGuardConfiguration struct {
	Interface string `default:"fp0" yaml:"interface"`
	// Mode is auto, kernel or userspace. auto uses the kernel module when
	// it is loaded and falls back to wireguard-go otherwise.
	Mode       string `default:"auto" yaml:"mode"`
	ListenPort int    `default:"51830" yaml:"listen_port"`
	MTU        int    `default:"1420" yaml:"mtu"`
	// PrivateKey is base64. Generated on first start if empty.
	PrivateKey string `yaml:"private_key"`
}

// DockerConfiguration controls the per-network bridges.
type DockerConfiguration struct {
	Socket string `default:"unix:///var/run/docker.sock" yaml:"socket"`
	// NetworkPrefix names the Docker networks: <prefix><network-id>.
	NetworkPrefix string `default:"featherproxy_" yaml:"network_prefix"`
	// BridgePrefix names the Linux bridges (max 15 chars in total).
	BridgePrefix string `default:"fpbr-" yaml:"bridge_prefix"`
	MTU          int    `default:"1420" yaml:"mtu"`
}

// DNSConfiguration controls the internal resolver.
type DNSConfiguration struct {
	Enabled bool   `default:"true" yaml:"enabled"`
	Port    int    `default:"53" yaml:"port"`
	Domain  string `default:"internal" yaml:"domain"`
	TTL     uint32 `default:"30" yaml:"ttl"`
	// Upstreams answer everything outside Domain.
	Upstreams []string `default:"[\"1.1.1.1:53\",\"1.0.0.1:53\"]" yaml:"upstreams"`
}

// SystemConfiguration holds paths.
type SystemConfiguration struct {
	DataDirectory string `default:"/var/lib/featherproxy" yaml:"data"`
	LogDirectory  string `default:"/var/log/featherproxy" yaml:"log_directory"`
}

// PanelConfiguration lets the agent pull its topology from FeatherPanel.
// When URL is empty the agent only accepts pushes on its own API.
type PanelConfiguration struct {
	URL   string `yaml:"url"`
	Token string `yaml:"token"`
	// PollInterval in seconds.
	PollInterval int `default:"60" yaml:"poll_interval"`
}

// StatePath is where the last applied topology is kept.
func (c *Configuration) StatePath() string {
	return filepath.Join(c.System.DataDirectory, "topology.json")
}

// Path is the file the configuration was read from.
func (c *Configuration) Path() string { return c.path }

// Load reads and validates the configuration file. When the file is missing
// keys that the agent can generate (API token, WireGuard key) they are
// generated and written back, so the first start of a fresh node works.
func Load(path string) (*Configuration, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, err
	}
	c.path = path
	changed, err := c.fillSecrets()
	if err != nil {
		return nil, err
	}
	if changed {
		if err := c.Write(); err != nil {
			return nil, fmt.Errorf("write generated secrets: %w", err)
		}
	}
	return c, nil
}

// Parse decodes and validates configuration bytes.
func Parse(b []byte) (*Configuration, error) {
	c := &Configuration{}
	if err := defaults.Set(c); err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return c, c.Validate()
}

// Validate checks required values.
func (c *Configuration) Validate() error {
	if c.NodeID == "" {
		return fmt.Errorf("node_id is required")
	}
	switch c.WireGuard.Mode {
	case "auto", "kernel", "userspace":
	default:
		return fmt.Errorf("wireguard.mode must be auto, kernel or userspace")
	}
	if l := len(c.WireGuard.Interface); l == 0 || l > 15 {
		return fmt.Errorf("wireguard.interface must be 1-15 characters")
	}
	if len(c.Docker.BridgePrefix) > 6 {
		return fmt.Errorf("docker.bridge_prefix must be at most 6 characters")
	}
	if c.WireGuard.PrivateKey != "" {
		if _, err := wgtypes.ParseKey(c.WireGuard.PrivateKey); err != nil {
			return fmt.Errorf("wireguard.private_key: %w", err)
		}
	}
	if c.API.Host != "" {
		if _, err := netip.ParseAddr(c.API.Host); err != nil {
			return fmt.Errorf("api.host must be an IP address")
		}
	}
	if c.API.Token != "" && len(c.API.Token) < 32 {
		return fmt.Errorf("api.token must be at least 32 characters")
	}
	return nil
}

func (c *Configuration) fillSecrets() (bool, error) {
	changed := false
	if c.API.Token == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return false, err
		}
		c.API.Token = hex.EncodeToString(b)
		changed = true
	}
	if c.WireGuard.PrivateKey == "" {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return false, err
		}
		c.WireGuard.PrivateKey = k.String()
		changed = true
	}
	return changed, nil
}

// PublicKey returns the WireGuard public key derived from the private key.
func (c *Configuration) PublicKey() string {
	k, err := wgtypes.ParseKey(c.WireGuard.PrivateKey)
	if err != nil {
		return ""
	}
	return k.PublicKey().String()
}

// Write saves the configuration back to its file with 0600 permissions.
func (c *Configuration) Write() error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}
