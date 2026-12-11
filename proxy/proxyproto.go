package proxy

import (
	"encoding/binary"
	"net/netip"
)

// v2Signature starts every PROXY protocol v2 header.
var v2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// HeaderV2 builds a PROXY protocol v2 header (PROXY command) for a
// connection from src to dst. stream is true for TCP, false for UDP.
func HeaderV2(src, dst netip.AddrPort, stream bool) []byte {
	srcA, dstA := src.Addr().Unmap(), dst.Addr().Unmap()
	if srcA.Is4() != dstA.Is4() {
		// Mixed families: map both to IPv6 so the header stays valid.
		srcA = netip.AddrFrom16(srcA.As16())
		dstA = netip.AddrFrom16(dstA.As16())
	}
	proto := byte(0x1) // STREAM
	if !stream {
		proto = 0x2 // DGRAM
	}
	var fam byte
	var addrs []byte
	if srcA.Is4() {
		fam = 0x10 // AF_INET
		s, d := srcA.As4(), dstA.As4()
		addrs = append(append(addrs, s[:]...), d[:]...)
	} else {
		fam = 0x20 // AF_INET6
		s, d := srcA.As16(), dstA.As16()
		addrs = append(append(addrs, s[:]...), d[:]...)
	}
	ports := make([]byte, 4)
	binary.BigEndian.PutUint16(ports[0:2], src.Port())
	binary.BigEndian.PutUint16(ports[2:4], dst.Port())
	addrs = append(addrs, ports...)

	h := make([]byte, 0, 16+len(addrs))
	h = append(h, v2Signature...)
	h = append(h, 0x21, fam|proto) // version 2, PROXY command
	l := make([]byte, 2)
	binary.BigEndian.PutUint16(l, uint16(len(addrs)))
	h = append(h, l...)
	return append(h, addrs...)
}
