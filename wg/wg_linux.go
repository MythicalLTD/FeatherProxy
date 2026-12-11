//go:build linux

package wg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"github.com/apex/log"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// RouteProtocol tags the routes FeatherProxy installs so it can find and
// remove its own routes without touching anyone else's.
const RouteProtocol = netlink.RouteProtocol(117)

type linuxTunnel struct {
	name string
	mode string
	mtu  int

	mu       sync.Mutex
	client   *wgctrl.Client
	dev      *device.Device
	uapi     net.Listener
	link     netlink.Link
	endpoint map[string]string // public key → endpoint we last set
}

// New creates (or adopts) the interface. mode is auto, kernel or userspace.
func New(name, mode string, mtu int) (Tunnel, error) {
	t := &linuxTunnel{name: name, mtu: mtu, endpoint: map[string]string{}}
	if existing, err := netlink.LinkByName(name); err == nil {
		// A leftover interface from a previous run. Remove it so we start
		// from a known state; the topology is re-applied right after.
		_ = netlink.LinkDel(existing)
	}
	var err error
	switch mode {
	case "kernel":
		err = t.createKernel()
	case "userspace":
		err = t.createUserspace()
	default:
		if err = t.createKernel(); err != nil {
			log.WithField("error", err).Info("kernel WireGuard unavailable, using wireguard-go")
			err = t.createUserspace()
		}
	}
	if err != nil {
		return nil, err
	}
	t.client, err = wgctrl.New()
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	t.link, err = netlink.LinkByName(name)
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	if err := netlink.LinkSetMTU(t.link, mtu); err != nil {
		_ = t.Close()
		return nil, err
	}
	if err := netlink.LinkSetUp(t.link); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

func (t *linuxTunnel) createKernel() error {
	la := netlink.NewLinkAttrs()
	la.Name = t.name
	la.MTU = t.mtu
	if err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: la, LinkType: "wireguard"}); err != nil {
		return fmt.Errorf("create kernel wireguard link: %w", err)
	}
	t.mode = "kernel"
	return nil
}

func (t *linuxTunnel) createUserspace() error {
	td, err := tun.CreateTUN(t.name, t.mtu)
	if err != nil {
		return fmt.Errorf("create tun device: %w", err)
	}
	logger := device.NewLogger(device.LogLevelError, "("+t.name+") ")
	t.dev = device.NewDevice(td, conn.NewDefaultBind(), logger)
	f, err := ipc.UAPIOpen(t.name)
	if err != nil {
		t.dev.Close()
		return fmt.Errorf("open uapi socket: %w", err)
	}
	t.uapi, err = ipc.UAPIListen(t.name, f)
	if err != nil {
		t.dev.Close()
		return fmt.Errorf("listen on uapi socket: %w", err)
	}
	go func() {
		for {
			c, err := t.uapi.Accept()
			if err != nil {
				return
			}
			go t.dev.IpcHandle(c)
		}
	}()
	if err := t.dev.Up(); err != nil {
		return err
	}
	t.mode = "userspace"
	return nil
}

func (t *linuxTunnel) Name() string { return t.name }
func (t *linuxTunnel) Mode() string { return t.mode }

func (t *linuxTunnel) Apply(cfg Config) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}
	cur, err := t.client.Device(t.name)
	if err != nil {
		return fmt.Errorf("read device: %w", err)
	}
	want := map[wgtypes.Key]bool{}
	var peers []wgtypes.PeerConfig
	for _, p := range cfg.Peers {
		pk, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			return fmt.Errorf("peer %s: %w", p.ID, err)
		}
		want[pk] = true
		pc := wgtypes.PeerConfig{
			PublicKey:         pk,
			ReplaceAllowedIPs: true,
		}
		for _, a := range p.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, net.IPNet{IP: a.Addr().AsSlice(), Mask: net.CIDRMask(a.Bits(), a.Addr().BitLen())})
		}
		ka := p.Keepalive
		pc.PersistentKeepaliveInterval = &ka
		// Only (re)set the endpoint when the panel changed it, so a peer
		// that roamed keeps working between topology pushes.
		if p.Endpoint != "" && t.endpoint[p.PublicKey] != p.Endpoint {
			addr, err := net.ResolveUDPAddr("udp", p.Endpoint)
			if err != nil {
				log.WithFields(log.Fields{"peer": p.ID, "error": err}).Warn("cannot resolve peer endpoint")
			} else {
				pc.Endpoint = addr
				t.endpoint[p.PublicKey] = p.Endpoint
			}
		}
		peers = append(peers, pc)
	}
	for _, p := range cur.Peers {
		if !want[p.PublicKey] {
			peers = append(peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
			delete(t.endpoint, p.PublicKey.String())
		}
	}
	port := cfg.ListenPort
	if err := t.client.ConfigureDevice(t.name, wgtypes.Config{PrivateKey: &key, ListenPort: &port, Peers: peers}); err != nil {
		return fmt.Errorf("configure device: %w", err)
	}
	if err := t.syncAddress(cfg.Address); err != nil {
		return err
	}
	if err := t.syncRoutes(cfg.Routes); err != nil {
		return err
	}
	return nil
}

func (t *linuxTunnel) syncAddress(want netip.Prefix) error {
	addrs, err := netlink.AddrList(t.link, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	found := false
	for _, a := range addrs {
		ones, _ := a.Mask.Size()
		ip, _ := netip.AddrFromSlice(a.IP.To4())
		if want.IsValid() && ip == want.Addr() && ones == want.Bits() {
			found = true
			continue
		}
		if err := netlink.AddrDel(t.link, &a); err != nil {
			return fmt.Errorf("remove stale address: %w", err)
		}
	}
	if found || !want.IsValid() {
		return nil
	}
	return netlink.AddrAdd(t.link, &netlink.Addr{IPNet: &net.IPNet{IP: want.Addr().AsSlice(), Mask: net.CIDRMask(want.Bits(), 32)}})
}

func (t *linuxTunnel) syncRoutes(want []Route) error {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{LinkIndex: t.link.Attrs().Index, Protocol: RouteProtocol}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return err
	}
	keep := map[string]string{}
	for _, p := range want {
		keep[p.Dst.String()] = srcString(p.Src)
	}
	for _, r := range routes {
		if r.Dst != nil {
			if src, ok := keep[r.Dst.String()]; ok && src == ipString(r.Src) {
				continue
			}
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("remove stale route: %w", err)
		}
	}
	for _, p := range want {
		r := &netlink.Route{
			LinkIndex: t.link.Attrs().Index,
			Dst:       &net.IPNet{IP: p.Dst.Addr().AsSlice(), Mask: net.CIDRMask(p.Dst.Bits(), 32)},
			Scope:     netlink.SCOPE_LINK,
			Protocol:  RouteProtocol,
		}
		if p.Src.IsValid() {
			r.Src = p.Src.AsSlice()
		}
		if err := netlink.RouteReplace(r); err != nil {
			return fmt.Errorf("route %s: %w", p.Dst, err)
		}
	}
	return nil
}

func srcString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func (t *linuxTunnel) Status() ([]PeerStatus, error) {
	d, err := t.client.Device(t.name)
	if err != nil {
		return nil, err
	}
	out := make([]PeerStatus, 0, len(d.Peers))
	for _, p := range d.Peers {
		ps := PeerStatus{
			PublicKey:     p.PublicKey.String(),
			LastHandshake: p.LastHandshakeTime,
			ReceiveBytes:  p.ReceiveBytes,
			TransmitBytes: p.TransmitBytes,
		}
		if p.Endpoint != nil {
			ps.Endpoint = p.Endpoint.String()
		}
		for _, a := range p.AllowedIPs {
			ps.AllowedIPs = append(ps.AllowedIPs, a.String())
		}
		out = append(out, ps)
	}
	return out, nil
}

func (t *linuxTunnel) Close() error {
	if t.client != nil {
		_ = t.client.Close()
	}
	if t.uapi != nil {
		_ = t.uapi.Close()
		_ = os.Remove("/var/run/wireguard/" + t.name + ".sock")
	}
	if t.dev != nil {
		t.dev.Close()
	}
	if l, err := netlink.LinkByName(t.name); err == nil {
		_ = netlink.LinkDel(l)
	}
	return nil
}

// KernelAvailable reports whether the WireGuard kernel module can create
// links on this machine.
func KernelAvailable() bool {
	la := netlink.NewLinkAttrs()
	la.Name = "fpwgprobe" + strconv.Itoa(os.Getpid()%1000)
	if err := netlink.LinkAdd(&netlink.GenericLink{LinkAttrs: la, LinkType: "wireguard"}); err != nil {
		return false
	}
	if l, err := netlink.LinkByName(la.Name); err == nil {
		_ = netlink.LinkDel(l)
	}
	return true
}
