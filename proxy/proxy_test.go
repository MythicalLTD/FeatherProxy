package proxy

import (
	"bufio"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherproxy/topology"
)

func TestHeaderV2IPv4(t *testing.T) {
	h := HeaderV2(netip.MustParseAddrPort("192.0.2.10:51234"), netip.MustParseAddrPort("198.51.100.5:25565"), true)
	want := "0d0a0d0a000d0a515549540a" + // signature
		"21" + "11" + "000c" + // v2 PROXY, TCP over IPv4, 12 bytes
		"c000020a" + "c6336405" + // addresses
		"c822" + "63dd" // ports 51234, 25565
	require.Equal(t, want, hex.EncodeToString(h))
}

func TestHeaderV2UDPAndIPv6(t *testing.T) {
	h := HeaderV2(netip.MustParseAddrPort("[2001:db8::1]:1000"), netip.MustParseAddrPort("192.0.2.1:2000"), false)
	require.Equal(t, byte(0x22), h[13]) // AF_INET6 | DGRAM, mixed families mapped to v6
	require.Equal(t, 16+36, len(h))
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().String()
}

func TestTCPProxyWithProxyProtocol(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backend.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		hdr := make([]byte, 28)
		_, _ = io.ReadFull(r, hdr)
		line, _ := r.ReadString('\n')
		got <- hdr
		_, _ = c.Write([]byte("pong:" + line))
	}()

	listen := freePort(t)
	m := NewManager(nil)
	defer m.Close()
	m.Sync([]topology.Proxy{{ID: "p1", Protocol: "tcp", Listen: listen, Target: backend.Addr().String(), ProxyProtocol: true}})
	require.Eventually(t, func() bool {
		st := m.Statuses()
		return len(st) == 1 && st[0].Running
	}, time.Second, 10*time.Millisecond)

	c, err := net.Dial("tcp", listen)
	require.NoError(t, err)
	defer c.Close()
	_, err = c.Write([]byte("ping\n"))
	require.NoError(t, err)
	reply, err := bufio.NewReader(c).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "pong:ping\n", reply)

	hdr := <-got
	require.Equal(t, v2Signature, hdr[:12])
	src := netip.MustParseAddrPort(c.LocalAddr().String())
	require.Equal(t, HeaderV2(src, netip.MustParseAddrPort(listen), true), hdr)
}

func TestUDPProxy(t *testing.T) {
	backend, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backend.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	listen := pc.LocalAddr().String()
	pc.Close()

	m := NewManager(nil)
	defer m.Close()
	m.Sync([]topology.Proxy{{ID: "u1", Protocol: "udp", Listen: listen, Target: backend.LocalAddr().String()}})

	c, err := net.Dial("udp", listen)
	require.NoError(t, err)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Write([]byte("hi"))
	require.NoError(t, err)
	buf := make([]byte, 100)
	n, err := c.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "echo:hi", string(buf[:n]))
}

func TestSyncStopsRemovedProxies(t *testing.T) {
	listen := freePort(t)
	m := NewManager(nil)
	m.Sync([]topology.Proxy{{ID: "p1", Protocol: "tcp", Listen: listen, Target: "127.0.0.1:1"}})
	require.Len(t, m.Statuses(), 1)
	m.Sync(nil)
	require.Empty(t, m.Statuses())
	// Port is free again.
	l, err := net.Listen("tcp", listen)
	require.NoError(t, err)
	l.Close()
}
