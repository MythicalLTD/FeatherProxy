package firewall

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherproxy/topology"
)

func join(rules [][]string) []string {
	var out []string
	for _, r := range rules {
		out = append(out, strings.Join(r, " "))
	}
	return out
}

func TestBuildAllowPolicy(t *testing.T) {
	chains, order := Build("FEATHERPROXY-A", Plan{
		WireGuard: "fp0",
		Mesh:      netip.MustParsePrefix("100.96.0.0/16"),
		Bridges: []Bridge{{
			NetworkID: "mc", Interface: "fpbr-abc", Subnet: netip.MustParsePrefix("10.200.0.0/16"), Policy: topology.PolicyAllow,
		}},
	})
	require.Equal(t, []string{"FEATHERPROXY-A", "FEATHERPROXY-A-mc"}, order)
	main := join(chains["FEATHERPROXY-A"])
	require.Contains(t, main, "-i fp0 -o fpbr-abc -s 10.200.0.0/16 -d 10.200.0.0/16 -j FEATHERPROXY-A-mc")
	require.Contains(t, main, "-i fpbr-abc -o fp0 -s 10.200.0.0/16 -d 10.200.0.0/16 -j ACCEPT")
	require.Contains(t, main, "-i fp0 -o fpbr-abc -j DROP")
	require.Equal(t, "-o fp0 -j DROP", main[len(main)-1])
	require.Equal(t, "-i fp0 -j DROP", main[len(main)-2])
	require.NotContains(t, main, "-i fp0 -o fp0 -j ACCEPT")
	require.Equal(t, "-j ACCEPT", join(chains["FEATHERPROXY-A-mc"])[1])
}

func TestBuildDenyPolicyAndRelay(t *testing.T) {
	chains, _ := Build("FEATHERPROXY-B", Plan{
		WireGuard: "fp0",
		Relay:     true,
		Bridges: []Bridge{{
			NetworkID: "mc", Interface: "fpbr-abc", Subnet: netip.MustParsePrefix("10.200.0.0/16"), Policy: topology.PolicyDeny,
			Gateways: []netip.Addr{netip.MustParseAddr("10.200.1.1"), netip.MustParseAddr("10.200.2.1")},
			Rules: []ResolvedRule{
				{From: []netip.Addr{netip.MustParseAddr("10.200.1.10")}, To: []netip.Addr{netip.MustParseAddr("10.200.2.10")}, Protocol: "tcp", Ports: "25565"},
				{Protocol: "any", Ports: "27015-27020"},
			},
		}},
	})
	acl := join(chains["FEATHERPROXY-B-mc"])
	require.Contains(t, acl, "-s 10.200.1.10/32 -d 10.200.2.10/32 -p tcp --dport 25565 -j ACCEPT")
	require.Contains(t, acl, "-p tcp --dport 27015:27020 -j ACCEPT")
	require.Contains(t, acl, "-p udp --dport 27015:27020 -j ACCEPT")
	require.Equal(t, "-j DROP", acl[len(acl)-1])
	require.Contains(t, acl, "-s 10.200.2.1/32 -j ACCEPT")
	require.Contains(t, join(chains["FEATHERPROXY-B"]), "-i fp0 -o fp0 -j ACCEPT")
}

func TestChainNameAlternates(t *testing.T) {
	require.Equal(t, "FEATHERPROXY-A", ChainName(0))
	require.Equal(t, "FEATHERPROXY-B", ChainName(1))
	require.Equal(t, "FEATHERPROXY-A", ChainName(2))
	require.LessOrEqual(t, len(ChainName(1)+"-"+shortID("a-very-long-network-identifier")), 28)
}
