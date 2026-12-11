// Package daemon ties the agent together: it holds the current topology and
// reconciles the tunnel, Docker networks, firewall, DNS and proxies to it.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/mythicalltd/featherproxy/dns"
	"github.com/mythicalltd/featherproxy/dockernet"
	"github.com/mythicalltd/featherproxy/firewall"
	"github.com/mythicalltd/featherproxy/proxy"
	"github.com/mythicalltd/featherproxy/topology"
	"github.com/mythicalltd/featherproxy/wg"
)

// ErrStale is returned when a topology is older than the applied one.
var ErrStale = errors.New("topology revision is older than the applied one")

// Docker is what the daemon needs from dockernet.
type Docker interface {
	SyncNetworks(ctx context.Context, locals []topology.LocalNetwork) error
	SyncMembers(ctx context.Context, desired []dockernet.Desired) ([]dockernet.Attachment, error)
	DetachAll(ctx context.Context, uuid string) error
	BridgeName(id string) string
	Ping(ctx context.Context) error
}

// Firewall is what the daemon needs from the firewall manager.
type Firewall interface {
	Apply(firewall.Plan) error
}

// Options are the static settings of the daemon.
type Options struct {
	NodeID     string
	PrivateKey string
	PublicKey  string
	ListenPort int
	StatePath  string
	DNSEnabled bool
	DNSDomain  string
}

// Daemon is the reconciler.
type Daemon struct {
	opts    Options
	tunnel  wg.Tunnel
	fw      Firewall
	docker  Docker
	dns     *dns.Server
	proxies *proxy.Manager

	mu          sync.RWMutex
	topo        *topology.Topology
	attachments []dockernet.Attachment
	lastErr     error
	lastApplied time.Time

	applyMu sync.Mutex
	kick    chan struct{}
}

// New creates a daemon from its parts.
func New(opts Options, tunnel wg.Tunnel, fw Firewall, docker Docker, resolver *dns.Server, proxies *proxy.Manager) *Daemon {
	return &Daemon{opts: opts, tunnel: tunnel, fw: fw, docker: docker, dns: resolver, proxies: proxies, kick: make(chan struct{}, 1)}
}

// Options returns the static settings.
func (d *Daemon) Options() Options { return d.opts }

// Tunnel returns the WireGuard tunnel.
func (d *Daemon) Tunnel() wg.Tunnel { return d.tunnel }

// Proxies returns the proxy manager.
func (d *Daemon) Proxies() *proxy.Manager { return d.proxies }

// Topology returns a copy of the applied topology, or nil.
func (d *Daemon) Topology() *topology.Topology {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.topo == nil {
		return nil
	}
	b, _ := json.Marshal(d.topo)
	var c topology.Topology
	_ = json.Unmarshal(b, &c)
	return &c
}

// Health returns the last reconcile error and time.
func (d *Daemon) Health() (time.Time, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastApplied, d.lastErr
}

// Attachments returns the containers currently attached.
func (d *Daemon) Attachments() []dockernet.Attachment {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return append([]dockernet.Attachment(nil), d.attachments...)
}

// LoadState applies the topology saved by the previous run, if any.
func (d *Daemon) LoadState(ctx context.Context) error {
	b, err := os.ReadFile(d.opts.StatePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var t topology.Topology
	if err := json.Unmarshal(b, &t); err != nil {
		return fmt.Errorf("saved topology: %w", err)
	}
	return d.Apply(ctx, &t)
}

// Apply validates a topology, reconciles everything to it and saves it.
func (d *Daemon) Apply(ctx context.Context, t *topology.Topology) error {
	if err := t.Validate(); err != nil {
		return fmt.Errorf("invalid topology: %w", err)
	}
	self, ok := t.Peer(d.opts.NodeID)
	if !ok {
		return fmt.Errorf("invalid topology: node %q is not in peers", d.opts.NodeID)
	}
	if d.opts.PublicKey != "" && self.PublicKey != d.opts.PublicKey {
		return fmt.Errorf("invalid topology: public key for node %q does not match this node's key", d.opts.NodeID)
	}
	d.mu.RLock()
	cur := d.topo
	d.mu.RUnlock()
	if cur != nil && t.Revision < cur.Revision {
		return ErrStale
	}

	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	err := d.reconcile(ctx, t)
	d.mu.Lock()
	d.topo = t
	d.lastErr = err
	d.lastApplied = time.Now()
	d.mu.Unlock()
	revisionGauge.Set(float64(t.Revision))
	if err != nil {
		reconcileErrors.Inc()
		return err
	}
	if err := d.save(t); err != nil {
		log.WithField("error", err).Warn("could not save topology")
	}
	return nil
}

// Reconcile re-applies the current topology, e.g. after Docker restarted.
func (d *Daemon) Reconcile(ctx context.Context) error {
	d.mu.RLock()
	t := d.topo
	d.mu.RUnlock()
	if t == nil {
		return nil
	}
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	err := d.reconcile(ctx, t)
	d.mu.Lock()
	d.lastErr = err
	d.lastApplied = time.Now()
	d.mu.Unlock()
	if err != nil {
		reconcileErrors.Inc()
	}
	return err
}

// Kick asks the background loop to reconcile soon.
func (d *Daemon) Kick() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

// Run reconciles periodically and on Kick until ctx ends.
func (d *Daemon) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.kick:
			// Coalesce bursts of events.
			time.Sleep(200 * time.Millisecond)
			select {
			case <-d.kick:
			default:
			}
		}
		if err := d.Reconcile(ctx); err != nil {
			log.WithField("error", err).Warn("reconcile failed")
		}
	}
}

func (d *Daemon) reconcile(ctx context.Context, t *topology.Topology) error {
	start := time.Now()
	defer func() { reconcileSeconds.Observe(time.Since(start).Seconds()) }()
	self := d.opts.NodeID
	me, _ := t.Peer(self)
	locals := t.LocalNetworks(self)
	var errs []error

	// 1. Bridges first: routes below use their gateways as source address.
	if d.docker != nil {
		if err := d.docker.SyncNetworks(ctx, locals); err != nil {
			errs = append(errs, fmt.Errorf("docker networks: %w", err))
		}
	}

	// 2. Tunnel.
	if d.tunnel != nil {
		if err := d.tunnel.Apply(d.tunnelConfig(t, me, locals)); err != nil {
			errs = append(errs, fmt.Errorf("wireguard: %w", err))
		}
	}

	// 3. Firewall.
	if d.fw != nil && d.tunnel != nil {
		if err := d.fw.Apply(d.firewallPlan(t, me, locals)); err != nil {
			errs = append(errs, fmt.Errorf("firewall: %w", err))
		}
	}

	// 4. DNS.
	if d.dns != nil {
		d.dns.Update(t)
		if d.opts.DNSEnabled {
			var addrs []netip.Addr
			for _, l := range locals {
				addrs = append(addrs, l.Gateway)
			}
			if ip, err := netip.ParseAddr(me.MeshIP); err == nil {
				addrs = append(addrs, ip)
			}
			d.dns.SetListeners(addrs)
		}
	}

	// 5. Containers.
	if d.docker != nil {
		var desired []dockernet.Desired
		for _, l := range locals {
			dd := dockernet.Desired{NetworkID: l.Network.ID}
			for _, m := range l.Network.Members {
				if m.NodeID == self {
					dd.Members = append(dd.Members, m)
				}
			}
			desired = append(desired, dd)
		}
		att, err := d.docker.SyncMembers(ctx, desired)
		if err != nil {
			errs = append(errs, fmt.Errorf("containers: %w", err))
		}
		d.mu.Lock()
		d.attachments = att
		d.mu.Unlock()
		attachedGauge.Set(float64(len(att)))
	}

	// 6. Proxies.
	if d.proxies != nil {
		var specs []topology.Proxy
		for _, p := range t.Proxies {
			if p.NodeID == self {
				specs = append(specs, p)
			}
		}
		d.proxies.Sync(specs)
	}
	networksGauge.Set(float64(len(locals)))
	peersGauge.Set(float64(len(t.Peers) - 1))
	return errors.Join(errs...)
}

func (d *Daemon) tunnelConfig(t *topology.Topology, me topology.Peer, locals []topology.LocalNetwork) wg.Config {
	meshNet := netip.MustParsePrefix(t.Mesh.Subnet).Masked()
	meshIP := netip.MustParseAddr(me.MeshIP)
	cfg := wg.Config{
		PrivateKey: d.opts.PrivateKey,
		ListenPort: d.opts.ListenPort,
		Address:    netip.PrefixFrom(meshIP, meshNet.Bits()),
	}
	for _, pl := range t.PlanPeers(me.ID) {
		if !pl.Direct || len(pl.AllowedIPs) == 0 {
			continue
		}
		ka := time.Duration(pl.Peer.Keepalive) * time.Second
		if ka == 0 {
			ka = 25 * time.Second
		}
		cfg.Peers = append(cfg.Peers, wg.PeerConfig{
			ID:         pl.Peer.ID,
			PublicKey:  pl.Peer.PublicKey,
			Endpoint:   pl.Peer.Endpoint,
			Keepalive:  ka,
			AllowedIPs: pl.AllowedIPs,
		})
	}
	gateways := map[string]netip.Addr{}
	for _, l := range locals {
		gateways[l.Network.ID] = l.Gateway
	}
	for _, n := range t.Networks {
		for node, s := range n.Slices {
			if node == me.ID {
				continue
			}
			cfg.Routes = append(cfg.Routes, wg.Route{Dst: netip.MustParsePrefix(s).Masked(), Src: gateways[n.ID]})
		}
	}
	sort.Slice(cfg.Routes, func(i, j int) bool { return cfg.Routes[i].Dst.String() < cfg.Routes[j].Dst.String() })
	return cfg
}

func (d *Daemon) firewallPlan(t *topology.Topology, me topology.Peer, locals []topology.LocalNetwork) firewall.Plan {
	p := firewall.Plan{
		WireGuard: d.tunnel.Name(),
		Mesh:      netip.MustParsePrefix(t.Mesh.Subnet).Masked(),
	}
	for _, other := range t.Peers {
		if other.Via == me.ID {
			p.Relay = true
		}
	}
	for _, l := range locals {
		var gws []netip.Addr
		for _, s := range l.Network.Slices {
			gws = append(gws, topology.GatewayFor(netip.MustParsePrefix(s)))
		}
		sort.Slice(gws, func(i, j int) bool { return gws[i].Less(gws[j]) })
		p.Bridges = append(p.Bridges, firewall.Bridge{
			NetworkID: l.Network.ID,
			Interface: d.docker.BridgeName(l.Network.ID),
			Subnet:    l.Subnet,
			Policy:    l.Network.Policy,
			Gateways:  gws,
			Rules:     ResolveRules(l.Network),
		})
	}
	return p
}

// ResolveRules turns aliases and UUIDs in a network's rules into addresses.
// A rule that names an unknown member matches nothing and is dropped.
func ResolveRules(n topology.Network) []firewall.ResolvedRule {
	lookup := func(ref string) ([]netip.Addr, bool) {
		if ref == "*" {
			return nil, true
		}
		for _, m := range n.Members {
			if m.Alias == ref || strings.EqualFold(m.ServerUUID, ref) {
				return []netip.Addr{netip.MustParseAddr(m.IP)}, true
			}
		}
		return nil, false
	}
	var out []firewall.ResolvedRule
	for _, r := range n.Rules {
		from, ok1 := lookup(r.From)
		to, ok2 := lookup(r.To)
		if !ok1 || !ok2 {
			continue
		}
		out = append(out, firewall.ResolvedRule{From: from, To: to, Protocol: r.Protocol, Ports: r.Ports})
	}
	return out
}

func (d *Daemon) save(t *topology.Topology) error {
	if d.opts.StatePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(d.opts.StatePath), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.opts.StatePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.opts.StatePath)
}

// ServerInfo is what FeatherWings needs to wire a server to its networks.
type ServerInfo struct {
	ServerUUID string            `json:"server_uuid"`
	Networks   []ServerNetwork   `json:"networks"`
	Env        map[string]string `json:"env"`
	DNS        []string          `json:"dns"`
}

// ServerNetwork is one membership of a server.
type ServerNetwork struct {
	Network  string `json:"network"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	Gateway  string `json:"gateway"`
	Docker   string `json:"docker_network"`
}

// Server describes a server's memberships on this node. Env holds the
// variables FeatherWings injects into the container.
func (d *Daemon) Server(uuid string, dockerName func(string) string) ServerInfo {
	info := ServerInfo{ServerUUID: uuid, Networks: []ServerNetwork{}, Env: map[string]string{}, DNS: []string{}}
	t := d.Topology()
	if t == nil {
		return info
	}
	locals := map[string]topology.LocalNetwork{}
	for _, l := range t.LocalNetworks(d.opts.NodeID) {
		locals[l.Network.ID] = l
	}
	domain := strings.Trim(d.opts.DNSDomain, ".")
	if domain == "" {
		domain = "internal"
	}
	for _, m := range t.MemberByServer(uuid) {
		if m.Member.NodeID != d.opts.NodeID {
			continue
		}
		l, ok := locals[m.Network]
		if !ok {
			continue
		}
		name := strings.ToLower(m.Member.ServerUUID)
		if m.Member.Alias != "" {
			name = m.Member.Alias
		}
		sn := ServerNetwork{
			Network:  m.Network,
			IP:       m.Member.IP,
			Hostname: name + "." + m.Network + "." + domain,
			Gateway:  l.Gateway.String(),
		}
		if dockerName != nil {
			sn.Docker = dockerName(m.Network)
		}
		info.Networks = append(info.Networks, sn)
	}
	if len(info.Networks) > 0 {
		first := info.Networks[0]
		info.Env["FEATHERPROXY_IP"] = first.IP
		info.Env["FEATHERPROXY_HOSTNAME"] = first.Hostname
		info.Env["FEATHERPROXY_NETWORK"] = first.Network
		info.Env["FEATHERPROXY_DNS"] = first.Gateway
		if d.opts.DNSEnabled {
			info.DNS = append(info.DNS, first.Gateway)
		}
		for _, n := range info.Networks {
			key := "FEATHERPROXY_IP_" + strings.ToUpper(strings.ReplaceAll(n.Network, "-", "_"))
			info.Env[key] = n.IP
		}
	}
	return info
}

// AttachServer reconciles a server's container now and returns its info.
func (d *Daemon) AttachServer(ctx context.Context, uuid string) error {
	return d.Reconcile(ctx)
}

// DetachServer disconnects a server's container from every network.
func (d *Daemon) DetachServer(ctx context.Context, uuid string) error {
	if d.docker == nil {
		return nil
	}
	return d.docker.DetachAll(ctx, uuid)
}

var (
	revisionGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "featherproxy", Name: "topology_revision", Help: "Revision of the applied topology.",
	})
	reconcileErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: "featherproxy", Name: "reconcile_errors_total", Help: "Reconcile runs that failed.",
	})
	reconcileSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: "featherproxy", Name: "reconcile_duration_seconds", Help: "Time spent reconciling.",
	})
	networksGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "featherproxy", Name: "local_networks", Help: "Private networks with a slice on this node.",
	})
	peersGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "featherproxy", Name: "peers", Help: "Remote peers in the topology.",
	})
	attachedGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "featherproxy", Name: "attached_containers", Help: "Containers attached to private networks on this node.",
	})
)

func init() {
	prometheus.MustRegister(revisionGauge, reconcileErrors, reconcileSeconds, networksGauge, peersGauge, attachedGauge)
}
