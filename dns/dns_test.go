package dns

import (
	"net"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherproxy/topology"
)

func topo() *topology.Topology {
	return &topology.Topology{
		Mesh: topology.Mesh{Subnet: "100.96.0.0/16"},
		Networks: []topology.Network{
			{ID: "mc", Subnet: "10.200.0.0/16", Members: []topology.Member{
				{ServerUUID: "AAAAAAAA-1111-1111-1111-111111111111", Alias: "lobby", NodeID: "a", IP: "10.200.1.10"},
				{ServerUUID: "bbbbbbbb-2222-2222-2222-222222222222", Alias: "proxy", NodeID: "b", IP: "10.200.2.10"},
			}},
			{ID: "fivem", Subnet: "10.201.0.0/16", Members: []topology.Member{
				{ServerUUID: "aaaaaaaa-1111-1111-1111-111111111111", NodeID: "a", IP: "10.201.1.20"},
			}},
		},
	}
}

func TestLookupIsolation(t *testing.T) {
	s := New("internal", 30, 0, nil)
	s.Update(topo())
	inMC := netip.MustParseAddr("10.200.1.99")
	inFiveM := netip.MustParseAddr("10.201.1.99")
	stranger := netip.MustParseAddr("10.9.9.9")

	ip, ok := s.Lookup("lobby.mc.internal", inMC)
	require.True(t, ok)
	require.Equal(t, "10.200.1.10", ip.String())

	// A member of another network cannot see mc's names.
	_, ok = s.Lookup("lobby.mc.internal", inFiveM)
	require.False(t, ok)
	_, ok = s.Lookup("proxy.mc.internal", stranger)
	require.False(t, ok)

	// <uuid>.internal answers with the address in the asker's network.
	ip, ok = s.Lookup("aaaaaaaa-1111-1111-1111-111111111111.internal.", inFiveM)
	require.True(t, ok)
	require.Equal(t, "10.201.1.20", ip.String())
	ip, ok = s.Lookup("AAAAAAAA-1111-1111-1111-111111111111.internal", inMC)
	require.True(t, ok)
	require.Equal(t, "10.200.1.10", ip.String())

	// The node itself (mesh or loopback) may resolve everything.
	_, ok = s.Lookup("proxy.mc.internal", netip.MustParseAddr("100.96.0.5"))
	require.True(t, ok)
	_, ok = s.Lookup("proxy.mc.internal", netip.Addr{})
	require.True(t, ok)
}

func TestServeDNSOverUDP(t *testing.T) {
	// Fake upstream that answers everything with 192.0.2.1.
	upPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	up := &mdns.Server{PacketConn: upPC, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 5}, A: net.ParseIP("192.0.2.1")}}
		_ = w.WriteMsg(m)
	})}
	go up.ActivateAndServe()
	defer up.Shutdown()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()

	s := New("internal", 30, port, []string{upPC.LocalAddr().String()})
	s.Update(topo())
	s.SetListeners([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	defer s.Close()
	require.Len(t, s.Listening(), 1)

	c := &mdns.Client{Timeout: 2 * time.Second}
	addr := pc.LocalAddr().String()

	q := new(mdns.Msg)
	q.SetQuestion("proxy.mc.internal.", mdns.TypeA)
	r, _, err := c.Exchange(q, addr)
	require.NoError(t, err)
	require.Len(t, r.Answer, 1)
	require.Equal(t, "10.200.2.10", r.Answer[0].(*mdns.A).A.String())
	require.True(t, r.Authoritative)

	q.SetQuestion("nope.mc.internal.", mdns.TypeA)
	r, _, err = c.Exchange(q, addr)
	require.NoError(t, err)
	require.Equal(t, mdns.RcodeNameError, r.Rcode)

	q.SetQuestion("proxy.mc.internal.", mdns.TypeAAAA)
	r, _, err = c.Exchange(q, addr)
	require.NoError(t, err)
	require.Equal(t, mdns.RcodeSuccess, r.Rcode)
	require.Empty(t, r.Answer)

	q.SetQuestion("example.com.", mdns.TypeA)
	r, _, err = c.Exchange(q, addr)
	require.NoError(t, err)
	require.Len(t, r.Answer, 1)
	require.Equal(t, "192.0.2.1", r.Answer[0].(*mdns.A).A.String())
}
