// Package proxy runs the optional L4 listeners: a public TCP or UDP port on
// the node that forwards to a member's private address, optionally with a
// PROXY protocol v2 header so the backend (Velocity, BungeeCord, HAProxy)
// sees the player's real address.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/mythicalltd/featherproxy/topology"
)

var (
	connections = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "featherproxy", Name: "proxy_connections_total",
		Help: "Connections (TCP) or sessions (UDP) accepted by L4 proxies.",
	}, []string{"proxy", "protocol"})
	bytesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "featherproxy", Name: "proxy_bytes_total",
		Help: "Bytes forwarded by L4 proxies.",
	}, []string{"proxy", "direction"})
	dialErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "featherproxy", Name: "proxy_dial_errors_total",
		Help: "Failed connections to proxy targets.",
	}, []string{"proxy"})
)

func init() { prometheus.MustRegister(connections, bytesTotal, dialErrors) }

// Resolver turns "<name>.internal" into an address.
type Resolver interface {
	InDomain(name string) bool
	Lookup(name string, client netip.Addr) (netip.Addr, bool)
}

// Manager runs the proxies of this node.
type Manager struct {
	resolver Resolver
	mu       sync.Mutex
	running  map[string]*instance
}

type instance struct {
	spec   topology.Proxy
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// Status is a proxy as reported by the API.
type Status struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen"`
	Target   string `json:"target"`
	Running  bool   `json:"running"`
	Error    string `json:"error,omitempty"`
}

// NewManager creates an empty manager.
func NewManager(r Resolver) *Manager {
	return &Manager{resolver: r, running: map[string]*instance{}}
}

// Sync starts, restarts and stops proxies to match specs.
func (m *Manager) Sync(specs []topology.Proxy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]topology.Proxy{}
	for _, s := range specs {
		want[s.ID] = s
	}
	for id, inst := range m.running {
		if s, ok := want[id]; ok && s == inst.spec && inst.err == nil {
			continue
		}
		inst.cancel()
		<-inst.done
		delete(m.running, id)
	}
	for id, s := range want {
		if _, ok := m.running[id]; ok {
			continue
		}
		m.running[id] = m.start(s)
	}
}

// Statuses lists the proxies.
func (m *Manager) Statuses() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.running))
	for _, inst := range m.running {
		st := Status{ID: inst.spec.ID, Protocol: inst.spec.Protocol, Listen: inst.spec.Listen, Target: inst.spec.Target}
		select {
		case <-inst.done:
		default:
			st.Running = true
		}
		if inst.err != nil {
			st.Error = inst.err.Error()
		}
		out = append(out, st)
	}
	return out
}

// Close stops every proxy.
func (m *Manager) Close() { m.Sync(nil) }

func (m *Manager) start(s topology.Proxy) *instance {
	ctx, cancel := context.WithCancel(context.Background())
	inst := &instance{spec: s, cancel: cancel, done: make(chan struct{})}
	var err error
	switch s.Protocol {
	case "tcp":
		var ln net.Listener
		ln, err = net.Listen("tcp", s.Listen)
		if err == nil {
			go func() {
				defer close(inst.done)
				m.serveTCP(ctx, s, ln)
			}()
		}
	case "udp":
		var pc net.PacketConn
		pc, err = net.ListenPacket("udp", s.Listen)
		if err == nil {
			go func() {
				defer close(inst.done)
				m.serveUDP(ctx, s, pc)
			}()
		}
	default:
		err = fmt.Errorf("unknown protocol %q", s.Protocol)
	}
	if err != nil {
		inst.err = err
		close(inst.done)
		log.WithFields(log.Fields{"proxy": s.ID, "error": err}).Error("cannot start proxy")
	} else {
		log.WithFields(log.Fields{"proxy": s.ID, "listen": s.Listen, "target": s.Target}).Info("proxy listening")
	}
	return inst
}

// target resolves the proxy target, looking up internal names on each use
// so it follows members that move.
func (m *Manager) target(s topology.Proxy) (string, error) {
	host, port, err := net.SplitHostPort(s.Target)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return s.Target, nil
	}
	if m.resolver != nil && m.resolver.InDomain(host) {
		ip, ok := m.resolver.Lookup(host, netip.Addr{})
		if !ok {
			return "", fmt.Errorf("%s does not resolve", host)
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	return s.Target, nil
}

func (m *Manager) serveTCP(ctx context.Context, s topology.Proxy, ln net.Listener) {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			log.WithFields(log.Fields{"proxy": s.ID, "error": err}).Warn("accept failed")
			time.Sleep(100 * time.Millisecond)
			continue
		}
		connections.WithLabelValues(s.ID, "tcp").Inc()
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.handleTCP(ctx, s, c)
		}()
	}
}

func (m *Manager) handleTCP(ctx context.Context, s topology.Proxy, client net.Conn) {
	defer client.Close()
	addr, err := m.target(s)
	if err != nil {
		dialErrors.WithLabelValues(s.ID).Inc()
		return
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	backend, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		dialErrors.WithLabelValues(s.ID).Inc()
		log.WithFields(log.Fields{"proxy": s.ID, "target": addr, "error": err}).Debug("dial failed")
		return
	}
	defer backend.Close()
	if s.ProxyProtocol {
		src := netip.MustParseAddrPort(client.RemoteAddr().String())
		dst := netip.MustParseAddrPort(client.LocalAddr().String())
		if _, err := backend.Write(HeaderV2(src, dst, true)); err != nil {
			return
		}
	}
	stop := context.AfterFunc(ctx, func() { client.Close(); backend.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(backend, client)
		bytesTotal.WithLabelValues(s.ID, "in").Add(float64(n))
		closeWrite(backend)
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(client, backend)
		bytesTotal.WithLabelValues(s.ID, "out").Add(float64(n))
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// udpIdle is how long a UDP session lives without traffic.
const udpIdle = 2 * time.Minute

func (m *Manager) serveUDP(ctx context.Context, s topology.Proxy, pc net.PacketConn) {
	go func() { <-ctx.Done(); _ = pc.Close() }()
	type session struct {
		conn *net.UDPConn
		last time.Time
	}
	var mu sync.Mutex
	sessions := map[string]*session{}
	defer func() {
		mu.Lock()
		for _, ss := range sessions {
			_ = ss.conn.Close()
		}
		mu.Unlock()
	}()
	localPort := uint16(0)
	if ap, err := netip.ParseAddrPort(pc.LocalAddr().String()); err == nil {
		localPort = ap.Port()
	}
	listenAddr := netip.MustParseAddrPort(s.Listen)
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		key := from.String()
		mu.Lock()
		ss, ok := sessions[key]
		mu.Unlock()
		if !ok {
			addr, err := m.target(s)
			if err != nil {
				dialErrors.WithLabelValues(s.ID).Inc()
				continue
			}
			raddr, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				dialErrors.WithLabelValues(s.ID).Inc()
				continue
			}
			conn, err := net.DialUDP("udp", nil, raddr)
			if err != nil {
				dialErrors.WithLabelValues(s.ID).Inc()
				continue
			}
			ss = &session{conn: conn, last: time.Now()}
			mu.Lock()
			sessions[key] = ss
			mu.Unlock()
			connections.WithLabelValues(s.ID, "udp").Inc()
			go func(key string, ss *session, client net.Addr) {
				rb := make([]byte, 65535)
				for {
					_ = ss.conn.SetReadDeadline(time.Now().Add(udpIdle))
					rn, err := ss.conn.Read(rb)
					if err != nil {
						mu.Lock()
						delete(sessions, key)
						mu.Unlock()
						_ = ss.conn.Close()
						return
					}
					bytesTotal.WithLabelValues(s.ID, "out").Add(float64(rn))
					_, _ = pc.WriteTo(rb[:rn], client)
				}
			}(key, ss, from)
		}
		payload := buf[:n]
		if s.ProxyProtocol {
			src := netip.MustParseAddrPort(from.String())
			dst := netip.AddrPortFrom(listenAddr.Addr(), localPort)
			payload = append(HeaderV2(src, dst, false), payload...)
		}
		bytesTotal.WithLabelValues(s.ID, "in").Add(float64(n))
		_, _ = ss.conn.Write(payload)
	}
}
