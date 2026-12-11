// Package dns is the internal resolver. It listens on this node's gateway
// address in every private network and answers:
//
//	<server-uuid>.internal           the server's address in the asker's network
//	<alias>.<network>.internal       a member by alias
//	<server-uuid>.<network>.internal a member by server UUID
//
// A client only gets answers for networks it is a member of, so names do
// not leak across private networks. Anything outside the internal domain is
// forwarded to the configured upstream resolvers.
package dns

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/apex/log"
	mdns "github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/mythicalltd/featherproxy/topology"
)

var queries = prometheus.NewCounterVec(prometheus.CounterOpts{
	Namespace: "featherproxy",
	Name:      "dns_queries_total",
	Help:      "DNS queries answered by the internal resolver.",
}, []string{"result"})

func init() { prometheus.MustRegister(queries) }

type record struct {
	network netip.Prefix
	ip      netip.Addr
}

// Server is the resolver.
type Server struct {
	domain    string
	ttl       uint32
	upstreams []string
	port      int

	mu        sync.RWMutex
	byName    map[string][]record // fqdn → candidates
	subnets   []netip.Prefix
	mesh      netip.Prefix
	listeners map[string][]*mdns.Server
	client    *mdns.Client
}

// New creates a resolver. Call Update to load records and SetListeners to
// start serving.
func New(domain string, ttl uint32, port int, upstreams []string) *Server {
	return &Server{
		domain:    strings.Trim(strings.ToLower(domain), ".") + ".",
		ttl:       ttl,
		port:      port,
		upstreams: upstreams,
		byName:    map[string][]record{},
		listeners: map[string][]*mdns.Server{},
		client:    &mdns.Client{Timeout: 3 * time.Second},
	}
}

// Update rebuilds the record table from a topology.
func (s *Server) Update(t *topology.Topology) {
	byName := map[string][]record{}
	var subnets []netip.Prefix
	for _, n := range t.Networks {
		sub, err := netip.ParsePrefix(n.Subnet)
		if err != nil {
			continue
		}
		sub = sub.Masked()
		subnets = append(subnets, sub)
		zone := n.ID + "." + s.domain
		for _, m := range n.Members {
			ip, err := netip.ParseAddr(m.IP)
			if err != nil {
				continue
			}
			r := record{network: sub, ip: ip}
			u := strings.ToLower(m.ServerUUID)
			byName[u+"."+zone] = append(byName[u+"."+zone], r)
			byName[u+"."+s.domain] = append(byName[u+"."+s.domain], r)
			if m.Alias != "" {
				byName[m.Alias+"."+zone] = append(byName[m.Alias+"."+zone], r)
			}
		}
	}
	mesh, _ := netip.ParsePrefix(t.Mesh.Subnet)
	s.mu.Lock()
	s.byName = byName
	s.subnets = subnets
	s.mesh = mesh.Masked()
	s.mu.Unlock()
}

// Lookup resolves a name for a client address. It is the core of the
// server and is used directly by the L4 proxy for "<name>.internal" targets.
func (s *Server) Lookup(name string, client netip.Addr) (netip.Addr, bool) {
	name = strings.ToLower(mdns.Fqdn(name))
	s.mu.RLock()
	defer s.mu.RUnlock()
	cands := s.byName[name]
	if len(cands) == 0 {
		return netip.Addr{}, false
	}
	trusted := !client.IsValid() || client.IsLoopback() || (s.mesh.IsValid() && s.mesh.Contains(client))
	for _, r := range cands {
		if r.network.Contains(client) {
			return r.ip, true
		}
	}
	if trusted {
		return cands[0].ip, true
	}
	return netip.Addr{}, false
}

// InDomain reports whether a name belongs to the internal domain.
func (s *Server) InDomain(name string) bool {
	return mdns.IsSubDomain(s.domain, strings.ToLower(mdns.Fqdn(name)))
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	if len(req.Question) != 1 {
		resp := new(mdns.Msg)
		resp.SetRcode(req, mdns.RcodeFormatError)
		_ = w.WriteMsg(resp)
		return
	}
	q := req.Question[0]
	client := addrOf(w.RemoteAddr())

	if !s.InDomain(q.Name) {
		s.forward(w, req, client)
		return
	}
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	ip, ok := s.Lookup(q.Name, client)
	switch {
	case !ok:
		resp.Rcode = mdns.RcodeNameError
		resp.Ns = []mdns.RR{s.soa()}
		queries.WithLabelValues("nxdomain").Inc()
	case q.Qtype == mdns.TypeA || q.Qtype == mdns.TypeANY:
		resp.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: s.ttl},
			A:   ip.AsSlice(),
		}}
		queries.WithLabelValues("answer").Inc()
	default:
		// Name exists but has no record of that type (e.g. AAAA).
		resp.Ns = []mdns.RR{s.soa()}
		queries.WithLabelValues("nodata").Inc()
	}
	_ = w.WriteMsg(resp)
}

func (s *Server) soa() mdns.RR {
	return &mdns.SOA{
		Hdr:     mdns.RR_Header{Name: s.domain, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: s.ttl},
		Ns:      "ns." + s.domain,
		Mbox:    "hostmaster." + s.domain,
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  s.ttl,
	}
}

func (s *Server) forward(w mdns.ResponseWriter, req *mdns.Msg, client netip.Addr) {
	s.mu.RLock()
	allowed := client.IsLoopback() || (s.mesh.IsValid() && s.mesh.Contains(client))
	for _, sub := range s.subnets {
		if sub.Contains(client) {
			allowed = true
		}
	}
	s.mu.RUnlock()
	if !allowed || len(s.upstreams) == 0 {
		resp := new(mdns.Msg)
		resp.SetRcode(req, mdns.RcodeRefused)
		_ = w.WriteMsg(resp)
		queries.WithLabelValues("refused").Inc()
		return
	}
	network := "udp"
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		network = "tcp"
	}
	c := *s.client
	c.Net = network
	for _, up := range s.upstreams {
		resp, _, err := c.Exchange(req, up)
		if err == nil && resp != nil && resp.Truncated && network == "udp" {
			tc := c
			tc.Net = "tcp"
			if r2, _, err2 := tc.Exchange(req, up); err2 == nil {
				resp = r2
			}
		}
		if err == nil && resp != nil {
			_ = w.WriteMsg(resp)
			queries.WithLabelValues("forwarded").Inc()
			return
		}
	}
	resp := new(mdns.Msg)
	resp.SetRcode(req, mdns.RcodeServerFailure)
	_ = w.WriteMsg(resp)
	queries.WithLabelValues("servfail").Inc()
}

// SetListeners makes the server listen on exactly these addresses (UDP and
// TCP on the configured port).
func (s *Server) SetListeners(addrs []netip.Addr) {
	want := map[string]bool{}
	for _, a := range addrs {
		want[netip.AddrPortFrom(a, uint16(s.port)).String()] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for addr, srvs := range s.listeners {
		if !want[addr] {
			for _, srv := range srvs {
				_ = srv.Shutdown()
			}
			delete(s.listeners, addr)
		}
	}
	for addr := range want {
		if _, ok := s.listeners[addr]; ok {
			continue
		}
		var srvs []*mdns.Server
		for _, proto := range []string{"udp", "tcp"} {
			started := make(chan error, 1)
			srv := &mdns.Server{Addr: addr, Net: proto, Handler: s, NotifyStartedFunc: func() { started <- nil }}
			go func() {
				if err := srv.ListenAndServe(); err != nil {
					select {
					case started <- err:
					default:
						log.WithFields(log.Fields{"addr": addr, "proto": proto, "error": err}).Warn("dns listener stopped")
					}
				}
			}()
			select {
			case err := <-started:
				if err != nil {
					log.WithFields(log.Fields{"addr": addr, "proto": proto, "error": err}).Warn("dns listener failed to start")
					continue
				}
			case <-time.After(2 * time.Second):
				log.WithFields(log.Fields{"addr": addr, "proto": proto}).Warn("dns listener did not start in time")
				continue
			}
			srvs = append(srvs, srv)
		}
		if len(srvs) > 0 {
			s.listeners[addr] = srvs
		}
	}
}

// Listening returns the addresses currently served.
func (s *Server) Listening() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.listeners))
	for a := range s.listeners {
		out = append(out, a)
	}
	return out
}

// Close stops every listener.
func (s *Server) Close() {
	s.SetListeners(nil)
}

func addrOf(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}
