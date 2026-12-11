package topology

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherproxy/internal/testutil"
)

func sample() *Topology {
	_, a := testutil.Key()
	_, b := testutil.Key()
	_, c := testutil.Key()
	return &Topology{
		Revision: 1,
		Mesh:     Mesh{Subnet: "100.96.0.0/16"},
		Peers: []Peer{
			{ID: "node-a", PublicKey: a, Endpoint: "203.0.113.1:51830", MeshIP: "100.96.0.1", Relay: true},
			{ID: "node-b", PublicKey: b, Endpoint: "203.0.113.2:51830", MeshIP: "100.96.0.2"},
			{ID: "node-c", PublicKey: c, MeshIP: "100.96.0.3", Via: "node-a"},
		},
		Networks: []Network{{
			ID:     "mc",
			Subnet: "10.200.0.0/16",
			Slices: map[string]string{"node-a": "10.200.1.0/24", "node-b": "10.200.2.0/24", "node-c": "10.200.3.0/24"},
			Members: []Member{
				{ServerUUID: "11111111-1111-1111-1111-111111111111", Alias: "proxy", NodeID: "node-a", IP: "10.200.1.10"},
				{ServerUUID: "22222222-2222-2222-2222-222222222222", Alias: "lobby", NodeID: "node-b", IP: "10.200.2.10"},
			},
		}},
	}
}

func TestValidateAcceptsSample(t *testing.T) {
	require.NoError(t, sample().Validate())
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Topology){
		"member outside slice":    func(t *Topology) { t.Networks[0].Members[0].IP = "10.200.2.50" },
		"member on gateway":       func(t *Topology) { t.Networks[0].Members[0].IP = "10.200.1.1" },
		"duplicate alias":         func(t *Topology) { t.Networks[0].Members[1].Alias = "proxy"; t.Networks[0].Members[1].IP = "10.200.2.11" },
		"overlapping slices":      func(t *Topology) { t.Networks[0].Slices["node-b"] = "10.200.1.128/25" },
		"slice outside subnet":    func(t *Topology) { t.Networks[0].Slices["node-b"] = "10.201.2.0/24" },
		"network overlaps mesh":   func(t *Topology) { t.Networks[0].Subnet = "100.96.0.0/12" },
		"bad key":                 func(t *Topology) { t.Peers[0].PublicKey = "nope" },
		"via unknown":             func(t *Topology) { t.Peers[2].Via = "node-x" },
		"via non relay":           func(t *Topology) { t.Peers[2].Via = "node-b" },
		"mesh ip outside":         func(t *Topology) { t.Peers[1].MeshIP = "10.0.0.1" },
		"bad network id":          func(t *Topology) { t.Networks[0].ID = "Bad_ID" },
		"member on node no slice": func(t *Topology) { delete(t.Networks[0].Slices, "node-b") },
		"bad proxy":               func(t *Topology) { t.Proxies = []Proxy{{ID: "p", NodeID: "node-a", Protocol: "sctp", Listen: "0.0.0.0:1", Target: "a:1"}} },
		"bad rule ports":          func(t *Topology) { t.Networks[0].Rules = []Rule{{From: "*", To: "*", Protocol: "tcp", Ports: "70000"}} },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			tp := sample()
			mut(tp)
			require.Error(t, tp.Validate())
		})
	}
}

func prefixes(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, ",")
}

func TestPlanPeersDirectAndRelay(t *testing.T) {
	tp := sample()

	// node-b: talks to node-a directly; node-c sits behind node-a.
	plans := tp.PlanPeers("node-b")
	require.Len(t, plans, 2)
	require.Equal(t, "node-a", plans[0].Peer.ID)
	require.True(t, plans[0].Direct)
	require.Equal(t, "10.200.1.0/24,10.200.3.0/24,100.96.0.1/32,100.96.0.3/32", prefixes(plans[0].AllowedIPs))
	require.False(t, plans[1].Direct)
	require.Empty(t, plans[1].AllowedIPs)

	// node-a (the relay): direct to both.
	plans = tp.PlanPeers("node-a")
	require.Equal(t, "10.200.2.0/24,100.96.0.2/32", prefixes(plans[0].AllowedIPs))
	require.Equal(t, "10.200.3.0/24,100.96.0.3/32", prefixes(plans[1].AllowedIPs))

	// node-c (relayed): everything goes through node-a.
	plans = tp.PlanPeers("node-c")
	require.Equal(t, "node-a", plans[0].Peer.ID)
	require.Equal(t, "10.200.1.0/24,10.200.2.0/24,100.96.0.1/32,100.96.0.2/32", prefixes(plans[0].AllowedIPs))
	require.False(t, plans[1].Direct)
}

func TestLocalAndRemote(t *testing.T) {
	tp := sample()
	l := tp.LocalNetworks("node-b")
	require.Len(t, l, 1)
	require.Equal(t, "10.200.2.1", l[0].Gateway.String())
	require.Equal(t, "10.200.0.0/16", l[0].Subnet.String())
	require.Equal(t, "10.200.1.0/24,10.200.3.0/24", prefixes(tp.RemoteSlices("node-b")))
	require.Len(t, tp.MemberByServer("22222222-2222-2222-2222-222222222222"), 1)
}

func TestParsePorts(t *testing.T) {
	lo, hi, err := ParsePorts("27015-27020")
	require.NoError(t, err)
	require.Equal(t, 27015, lo)
	require.Equal(t, 27020, hi)
	_, _, err = ParsePorts("0")
	require.Error(t, err)
}
