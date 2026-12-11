package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseDefaults(t *testing.T) {
	c, err := Parse([]byte("node_id: node-a\n"))
	require.NoError(t, err)
	require.Equal(t, "fp0", c.WireGuard.Interface)
	require.Equal(t, 51830, c.WireGuard.ListenPort)
	require.Equal(t, "auto", c.WireGuard.Mode)
	require.Equal(t, 8443, c.API.Port)
	require.Equal(t, "127.0.0.1", c.API.Host)
	require.Equal(t, "internal", c.DNS.Domain)
	require.Equal(t, []string{"1.1.1.1:53", "1.0.0.1:53"}, c.DNS.Upstreams)
	require.True(t, c.DNS.Enabled)
}

func TestParseRejects(t *testing.T) {
	for _, y := range []string{
		"wireguard: {mode: kernel}\n",
		"node_id: a\nwireguard: {mode: magic}\n",
		"node_id: a\nwireguard: {interface: averyveryverylongname}\n",
		"node_id: a\napi: {token: short}\n",
		"node_id: a\nwireguard: {private_key: nope}\n",
	} {
		_, err := Parse([]byte(y))
		require.Error(t, err, y)
	}
}

func TestLoadGeneratesSecrets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yml")
	require.NoError(t, os.WriteFile(p, []byte("node_id: node-a\n"), 0o600))
	c, err := Load(p)
	require.NoError(t, err)
	require.Len(t, c.API.Token, 64)
	require.NotEmpty(t, c.PublicKey())

	again, err := Load(p)
	require.NoError(t, err)
	require.Equal(t, c.API.Token, again.API.Token)
	require.Equal(t, c.PublicKey(), again.PublicKey())
	st, err := os.Stat(p)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())
}
