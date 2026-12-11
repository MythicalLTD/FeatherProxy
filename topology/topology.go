// Package topology describes the desired state of the private mesh as seen by
// one node. FeatherPanel is the source of truth: it pushes a Topology document
// to every FeatherProxy agent, and each agent reconciles its local WireGuard
// device, routes, Docker networks, firewall rules, DNS records and L4 proxies
// to match it.
package topology

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Topology is the full desired state pushed to a single node.
type Topology struct {
	// Revision is a monotonically increasing number set by the panel. Agents
	// refuse documents older than the one they already applied.
	Revision int64 `json:"revision" yaml:"revision"`
	// Mesh describes the node-to-node overlay.
	Mesh Mesh `json:"mesh" yaml:"mesh"`
	// Peers lists every node in the mesh, including this node.
	Peers []Peer `json:"peers" yaml:"peers"`
	// Networks lists the private networks that have at least one slice on a
	// node of the mesh.
	Networks []Network `json:"networks" yaml:"networks"`
	// Proxies lists the L4 proxies the panel wants on this node.
	Proxies []Proxy `json:"proxies" yaml:"proxies"`
}

// Mesh is the node overlay itself.
type Mesh struct {
	// Subnet holds the per-node mesh addresses, e.g. 100.96.0.0/16.
	Subnet string `json:"subnet" yaml:"subnet"`
}

// Peer is one FeatherProxy node.
type Peer struct {
	// ID is the panel's node identifier (UUID or numeric id as string).
	ID string `json:"id" yaml:"id"`
	// PublicKey is the node's WireGuard public key (base64).
	PublicKey string `json:"public_key" yaml:"public_key"`
	// Endpoint is host:port where the node's WireGuard listener is reachable.
	// Empty when the node is behind NAT and cannot be dialled directly.
	Endpoint string `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	// MeshIP is the node's address inside Mesh.Subnet.
	MeshIP string `json:"mesh_ip" yaml:"mesh_ip"`
	// Via names another peer that relays traffic for this peer. Used as the
	// fallback when two nodes cannot reach each other directly.
	Via string `json:"via,omitempty" yaml:"via,omitempty"`
	// Relay marks a peer that is willing to forward traffic for others.
	Relay bool `json:"relay,omitempty" yaml:"relay,omitempty"`
	// Keepalive in seconds; 0 lets the agent pick (25s when behind NAT).
	Keepalive int `json:"keepalive,omitempty" yaml:"keepalive,omitempty"`
}

// Policy decides what traffic is allowed between members of a network.
type Policy string

const (
	// PolicyAllow lets every member reach every other member on every port.
	PolicyAllow Policy = "allow"
	// PolicyDeny only lets through traffic matched by a Rule.
	PolicyDeny Policy = "deny"
)

// Network is one private network.
type Network struct {
	// ID is a short stable identifier (lowercase letters, digits, dashes),
	// also used as the DNS zone label: <alias>.<id>.internal.
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// Subnet is the whole private range, e.g. 10.200.0.0/16.
	Subnet string `json:"subnet" yaml:"subnet"`
	// Slices maps a node id to the part of Subnet that node hands out to its
	// containers, e.g. {"node-a": "10.200.1.0/24"}.
	Slices map[string]string `json:"slices" yaml:"slices"`
	// Policy is allow (default) or deny.
	Policy Policy `json:"policy,omitempty" yaml:"policy,omitempty"`
	// Rules are evaluated when Policy is deny.
	Rules []Rule `json:"rules,omitempty" yaml:"rules,omitempty"`
	// Members are the servers attached to the network.
	Members []Member `json:"members" yaml:"members"`
}

// Rule allows traffic between members when the network policy is deny.
type Rule struct {
	// From and To are member aliases, server UUIDs, or "*".
	From     string `json:"from" yaml:"from"`
	To       string `json:"to" yaml:"to"`
	Protocol string `json:"protocol" yaml:"protocol"` // tcp, udp or any
	// Ports is a single port "25565" or a range "27015-27020"; empty = all.
	Ports string `json:"ports,omitempty" yaml:"ports,omitempty"`
}

// Member is a server attached to a network.
type Member struct {
	ServerUUID string `json:"server_uuid" yaml:"server_uuid"`
	// Alias is an optional DNS label, e.g. "lobby" → lobby.<network>.internal.
	Alias  string `json:"alias,omitempty" yaml:"alias,omitempty"`
	NodeID string `json:"node_id" yaml:"node_id"`
	// IP is the member's address. It must sit inside the slice of NodeID.
	IP string `json:"ip" yaml:"ip"`
}

// Proxy is an L4 listener on this node that forwards to a private address.
type Proxy struct {
	ID       string `json:"id" yaml:"id"`
	NodeID   string `json:"node_id" yaml:"node_id"`
	Protocol string `json:"protocol" yaml:"protocol"` // tcp or udp
	// Listen is host:port on the node, e.g. 0.0.0.0:25565.
	Listen string `json:"listen" yaml:"listen"`
	// Target is a private ip:port or <name>.internal:port.
	Target string `json:"target" yaml:"target"`
	// ProxyProtocol prepends a PROXY protocol v2 header so the backend sees
	// the real client address (Velocity, BungeeCord, HAProxy...).
	ProxyProtocol bool `json:"proxy_protocol,omitempty" yaml:"proxy_protocol,omitempty"`
}

var (
	idPattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	nodeIDRegexp = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	uuidPattern  = regexp.MustCompile(`^[0-9a-fA-F-]{8,36}$`)
)

// Validate checks the document for internal consistency. It does not look
// at the local machine.
func (t *Topology) Validate() error {
	meshNet, err := netip.ParsePrefix(t.Mesh.Subnet)
	if err != nil {
		return fmt.Errorf("mesh.subnet: %w", err)
	}
	meshNet = meshNet.Masked()

	peers := map[string]*Peer{}
	meshIPs := map[netip.Addr]string{}
	for i := range t.Peers {
		p := &t.Peers[i]
		if !nodeIDRegexp.MatchString(p.ID) {
			return fmt.Errorf("peer %q: invalid id", p.ID)
		}
		if _, dup := peers[p.ID]; dup {
			return fmt.Errorf("peer %q: duplicate id", p.ID)
		}
		peers[p.ID] = p
		if err := validateKey(p.PublicKey); err != nil {
			return fmt.Errorf("peer %q: public_key: %w", p.ID, err)
		}
		ip, err := netip.ParseAddr(p.MeshIP)
		if err != nil || !meshNet.Contains(ip) {
			return fmt.Errorf("peer %q: mesh_ip %q is not inside %s", p.ID, p.MeshIP, meshNet)
		}
		if other, dup := meshIPs[ip]; dup {
			return fmt.Errorf("peer %q: mesh_ip already used by %q", p.ID, other)
		}
		meshIPs[ip] = p.ID
		if p.Endpoint != "" {
			if _, err := netip.ParseAddrPort(p.Endpoint); err != nil {
				if !hostPortPattern.MatchString(p.Endpoint) {
					return fmt.Errorf("peer %q: endpoint %q must be host:port", p.ID, p.Endpoint)
				}
			}
		}
		if p.Keepalive < 0 || p.Keepalive > 3600 {
			return fmt.Errorf("peer %q: keepalive out of range", p.ID)
		}
	}
	for _, p := range t.Peers {
		if p.Via == "" {
			continue
		}
		relay, ok := peers[p.Via]
		if !ok {
			return fmt.Errorf("peer %q: via %q is not a known peer", p.ID, p.Via)
		}
		if !relay.Relay || relay.Via != "" || relay.ID == p.ID {
			return fmt.Errorf("peer %q: via %q must be a direct peer marked relay", p.ID, p.Via)
		}
	}

	var subnets []netip.Prefix
	ids := map[string]bool{}
	for _, n := range t.Networks {
		if !idPattern.MatchString(n.ID) {
			return fmt.Errorf("network %q: id must be lowercase letters, digits and dashes", n.ID)
		}
		if ids[n.ID] {
			return fmt.Errorf("network %q: duplicate id", n.ID)
		}
		ids[n.ID] = true
		sub, err := netip.ParsePrefix(n.Subnet)
		if err != nil || !sub.Addr().Is4() {
			return fmt.Errorf("network %q: subnet %q must be an IPv4 prefix", n.ID, n.Subnet)
		}
		sub = sub.Masked()
		if sub.Bits() > 29 {
			return fmt.Errorf("network %q: subnet too small", n.ID)
		}
		if sub.Overlaps(meshNet) {
			return fmt.Errorf("network %q: subnet overlaps the mesh subnet", n.ID)
		}
		for _, o := range subnets {
			if o.Overlaps(sub) {
				return fmt.Errorf("network %q: subnet overlaps another network", n.ID)
			}
		}
		subnets = append(subnets, sub)
		switch n.Policy {
		case "", PolicyAllow, PolicyDeny:
		default:
			return fmt.Errorf("network %q: unknown policy %q", n.ID, n.Policy)
		}

		var slices []netip.Prefix
		for node, s := range n.Slices {
			if _, ok := peers[node]; !ok {
				return fmt.Errorf("network %q: slice for unknown node %q", n.ID, node)
			}
			sl, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("network %q: slice %q: %w", n.ID, s, err)
			}
			sl = sl.Masked()
			if sl.Bits() < sub.Bits() || !sub.Contains(sl.Addr()) || sl.Bits() > 29 {
				return fmt.Errorf("network %q: slice %s must be a /29 or larger inside %s", n.ID, sl, sub)
			}
			for _, o := range slices {
				if o.Overlaps(sl) {
					return fmt.Errorf("network %q: slices overlap", n.ID)
				}
			}
			slices = append(slices, sl)
		}

		aliases := map[string]bool{}
		ips := map[netip.Addr]bool{}
		servers := map[string]bool{}
		for _, m := range n.Members {
			if !uuidPattern.MatchString(m.ServerUUID) {
				return fmt.Errorf("network %q: member %q: invalid server uuid", n.ID, m.ServerUUID)
			}
			if servers[strings.ToLower(m.ServerUUID)] {
				return fmt.Errorf("network %q: member %q listed twice", n.ID, m.ServerUUID)
			}
			servers[strings.ToLower(m.ServerUUID)] = true
			if m.Alias != "" {
				if !idPattern.MatchString(m.Alias) {
					return fmt.Errorf("network %q: alias %q is not a valid DNS label", n.ID, m.Alias)
				}
				if aliases[m.Alias] {
					return fmt.Errorf("network %q: alias %q used twice", n.ID, m.Alias)
				}
				aliases[m.Alias] = true
			}
			slice, ok := n.Slices[m.NodeID]
			if !ok {
				return fmt.Errorf("network %q: member %q is on node %q, which has no slice", n.ID, m.ServerUUID, m.NodeID)
			}
			sl := netip.MustParsePrefix(slice).Masked()
			ip, err := netip.ParseAddr(m.IP)
			if err != nil || !sl.Contains(ip) {
				return fmt.Errorf("network %q: member %q ip %q is not inside slice %s", n.ID, m.ServerUUID, m.IP, sl)
			}
			if ip == sl.Addr() || ip == GatewayFor(sl) || ip == lastAddr(sl) {
				return fmt.Errorf("network %q: member %q ip %s is reserved", n.ID, m.ServerUUID, ip)
			}
			if ips[ip] {
				return fmt.Errorf("network %q: ip %s used twice", n.ID, ip)
			}
			ips[ip] = true
		}
		for _, r := range n.Rules {
			if err := r.validate(); err != nil {
				return fmt.Errorf("network %q: %w", n.ID, err)
			}
		}
	}

	pids := map[string]bool{}
	for _, p := range t.Proxies {
		if !idPattern.MatchString(p.ID) || pids[p.ID] {
			return fmt.Errorf("proxy %q: invalid or duplicate id", p.ID)
		}
		pids[p.ID] = true
		if p.Protocol != "tcp" && p.Protocol != "udp" {
			return fmt.Errorf("proxy %q: protocol must be tcp or udp", p.ID)
		}
		if _, err := netip.ParseAddrPort(p.Listen); err != nil {
			return fmt.Errorf("proxy %q: listen must be ip:port", p.ID)
		}
		if !hostPortPattern.MatchString(p.Target) {
			return fmt.Errorf("proxy %q: target must be host:port", p.ID)
		}
	}
	return nil
}

var hostPortPattern = regexp.MustCompile(`^[A-Za-z0-9.\-]+:[0-9]{1,5}$`)

func (r Rule) validate() error {
	switch r.Protocol {
	case "tcp", "udp", "any", "":
	default:
		return fmt.Errorf("rule protocol %q must be tcp, udp or any", r.Protocol)
	}
	if r.From == "" || r.To == "" {
		return fmt.Errorf("rule needs from and to")
	}
	if r.Ports != "" {
		if _, _, err := ParsePorts(r.Ports); err != nil {
			return err
		}
	}
	return nil
}

// ParsePorts parses "25565" or "27015-27020".
func ParsePorts(s string) (int, int, error) {
	var lo, hi int
	if strings.Contains(s, "-") {
		if _, err := fmt.Sscanf(s, "%d-%d", &lo, &hi); err != nil {
			return 0, 0, fmt.Errorf("ports %q: %w", s, err)
		}
	} else {
		if _, err := fmt.Sscanf(s, "%d", &lo); err != nil {
			return 0, 0, fmt.Errorf("ports %q: %w", s, err)
		}
		hi = lo
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("ports %q out of range", s)
	}
	return lo, hi, nil
}

func validateKey(k string) error {
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return err
	}
	if len(b) != 32 {
		return fmt.Errorf("must be 32 bytes")
	}
	return nil
}

// GatewayFor returns the first usable address of a slice. The agent puts it
// on the node's bridge for that network and serves DNS on it.
func GatewayFor(slice netip.Prefix) netip.Addr {
	return slice.Masked().Addr().Next()
}

func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	a := p.Addr().As4()
	host := 32 - p.Bits()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Peer returns the peer with the given id.
func (t *Topology) Peer(id string) (Peer, bool) {
	for _, p := range t.Peers {
		if p.ID == id {
			return p, true
		}
	}
	return Peer{}, false
}

// Network returns the network with the given id.
func (t *Topology) Network(id string) (Network, bool) {
	for _, n := range t.Networks {
		if n.ID == id {
			return n, true
		}
	}
	return Network{}, false
}

// PeerPlan is the WireGuard view of one remote peer from this node.
type PeerPlan struct {
	Peer       Peer
	AllowedIPs []netip.Prefix
	// Direct is false for peers reached through a relay: they get no
	// WireGuard entry of their own and their prefixes ride on the relay.
	Direct bool
}

// PlanPeers works out, for node self, which remote peers get a WireGuard
// entry and which prefixes each of them carries.
func (t *Topology) PlanPeers(self string) []PeerPlan {
	me, _ := t.Peer(self)
	prefixes := t.prefixesByNode()
	plans := map[string]*PeerPlan{}
	var order []string
	for _, p := range t.Peers {
		if p.ID == self {
			continue
		}
		plans[p.ID] = &PeerPlan{Peer: p, Direct: true}
		order = append(order, p.ID)
	}
	for _, p := range t.Peers {
		if p.ID == self {
			continue
		}
		owner := p.ID
		// Traffic to a relayed peer goes through its relay, unless we are
		// that relay. When we are relayed ourselves, everything that is not
		// our relay's own goes through our relay.
		if p.Via != "" && p.Via != self {
			owner = p.Via
			plans[p.ID].Direct = false
		} else if me.Via != "" && p.ID != me.Via {
			owner = me.Via
			plans[p.ID].Direct = false
		}
		if owner == self {
			continue
		}
		plans[owner].AllowedIPs = append(plans[owner].AllowedIPs, prefixes[p.ID]...)
	}
	out := make([]PeerPlan, 0, len(order))
	for _, id := range order {
		pl := plans[id]
		sort.Slice(pl.AllowedIPs, func(i, j int) bool { return pl.AllowedIPs[i].String() < pl.AllowedIPs[j].String() })
		out = append(out, *pl)
	}
	return out
}

// prefixesByNode lists, per node, the mesh /32 and every network slice the
// node owns.
func (t *Topology) prefixesByNode() map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for _, p := range t.Peers {
		if ip, err := netip.ParseAddr(p.MeshIP); err == nil {
			out[p.ID] = append(out[p.ID], netip.PrefixFrom(ip, 32))
		}
	}
	for _, n := range t.Networks {
		for node, s := range n.Slices {
			if pf, err := netip.ParsePrefix(s); err == nil {
				out[node] = append(out[node], pf.Masked())
			}
		}
	}
	return out
}

// LocalNetworks returns the networks that have a slice on node self, with
// that slice.
func (t *Topology) LocalNetworks(self string) []LocalNetwork {
	var out []LocalNetwork
	for _, n := range t.Networks {
		s, ok := n.Slices[self]
		if !ok {
			continue
		}
		sl := netip.MustParsePrefix(s).Masked()
		out = append(out, LocalNetwork{
			Network: n,
			Subnet:  netip.MustParsePrefix(n.Subnet).Masked(),
			Slice:   sl,
			Gateway: GatewayFor(sl),
		})
	}
	return out
}

// LocalNetwork is a network as it exists on one node.
type LocalNetwork struct {
	Network Network
	Subnet  netip.Prefix
	Slice   netip.Prefix
	Gateway netip.Addr
}

// RemoteSlices returns, for node self, every slice that lives on another
// node. These are routed through the WireGuard interface.
func (t *Topology) RemoteSlices(self string) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range t.Networks {
		for node, s := range n.Slices {
			if node == self {
				continue
			}
			out = append(out, netip.MustParsePrefix(s).Masked())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// MemberByServer finds every network membership of a server.
func (t *Topology) MemberByServer(uuid string) []Membership {
	var out []Membership
	for _, n := range t.Networks {
		for _, m := range n.Members {
			if strings.EqualFold(m.ServerUUID, uuid) {
				out = append(out, Membership{Network: n.ID, Member: m})
			}
		}
	}
	return out
}

// Membership pairs a member with its network.
type Membership struct {
	Network string
	Member  Member
}
