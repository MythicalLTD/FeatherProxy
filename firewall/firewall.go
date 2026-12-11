// Package firewall keeps the iptables rules that connect the WireGuard
// interface to the per-network Docker bridges and enforce each network's
// policy. Rules live in FeatherProxy's own chains, jumped to from the
// DOCKER-USER chain so they run before Docker's own isolation rules.
package firewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"

	"github.com/mythicalltd/featherproxy/topology"
)

// HookChain is the Docker chain FeatherProxy hooks into.
const HookChain = "DOCKER-USER"

// ChainPrefix names every chain FeatherProxy owns.
const ChainPrefix = "FEATHERPROXY"

// Bridge is one local network as the firewall sees it.
type Bridge struct {
	NetworkID string
	Interface string
	Subnet    netip.Prefix
	Policy    topology.Policy
	// Gateways are every node's gateway address in this network. Node hosts
	// (L4 proxies, health checks) send from them and are always allowed.
	Gateways []netip.Addr
	// Rules are already resolved to member addresses.
	Rules []ResolvedRule
}

// ResolvedRule is a topology.Rule with aliases turned into addresses. An
// empty From or To means any member of the network.
type ResolvedRule struct {
	From     []netip.Addr
	To       []netip.Addr
	Protocol string
	Ports    string
}

// Plan is everything the firewall needs to know.
type Plan struct {
	WireGuard string
	Mesh      netip.Prefix
	Bridges   []Bridge
	// Relay lets traffic in and out of the WireGuard interface, so this node
	// can forward for peers that cannot reach each other directly.
	Relay bool
}

// Build turns a plan into chains of rules. The main chain is returned under
// the name main; per-network policy chains follow. The result is pure, so it
// is unit tested without iptables.
func Build(main string, p Plan) (map[string][][]string, []string) {
	chains := map[string][][]string{}
	order := []string{main}
	add := func(chain string, args ...string) {
		chains[chain] = append(chains[chain], args)
	}
	wg := p.WireGuard

	add(main, "-i", wg, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	add(main, "-o", wg, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")

	bridges := append([]Bridge(nil), p.Bridges...)
	sort.Slice(bridges, func(i, j int) bool { return bridges[i].NetworkID < bridges[j].NetworkID })
	for _, b := range bridges {
		acl := main + "-" + shortID(b.NetworkID)
		order = append(order, acl)
		sub := b.Subnet.String()
		// Remote members of the same network, and the mesh addresses of
		// other nodes (L4 proxies), reach local members through the policy.
		add(main, "-i", wg, "-o", b.Interface, "-s", sub, "-d", sub, "-j", acl)
		if p.Mesh.IsValid() {
			add(main, "-i", wg, "-o", b.Interface, "-s", p.Mesh.String(), "-d", sub, "-j", "ACCEPT")
		}
		// Local members talking to each other across the bridge.
		add(main, "-i", b.Interface, "-o", b.Interface, "-j", acl)
		// Local members reaching remote members; the policy is enforced on
		// the receiving node.
		add(main, "-i", b.Interface, "-o", wg, "-s", sub, "-d", sub, "-j", "ACCEPT")
		// Anything else crossing between this bridge and the tunnel is a
		// spoof or a leak into another network.
		add(main, "-i", wg, "-o", b.Interface, "-j", "DROP")
		add(main, "-i", b.Interface, "-o", wg, "-j", "DROP")
		// Private networks never reach any other interface.
		add(main, "-i", b.Interface, "!", "-o", b.Interface, "-j", "DROP")

		add(acl, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
		for _, gw := range b.Gateways {
			add(acl, "-s", gw.String()+"/32", "-j", "ACCEPT")
		}
		if b.Policy == topology.PolicyDeny {
			add(acl, "-p", "icmp", "--icmp-type", "echo-request", "-j", "ACCEPT")
			for _, r := range b.Rules {
				for _, args := range ruleArgs(r) {
					add(acl, args...)
				}
			}
			add(acl, "-j", "DROP")
		} else {
			add(acl, "-j", "ACCEPT")
		}
	}
	if p.Relay {
		add(main, "-i", wg, "-o", wg, "-j", "ACCEPT")
	}
	// Nothing else is forwarded into or out of the tunnel: other containers
	// on the node cannot borrow it to reach private networks.
	add(main, "-i", wg, "-j", "DROP")
	add(main, "-o", wg, "-j", "DROP")
	return chains, order
}

func ruleArgs(r ResolvedRule) [][]string {
	froms := addrArgs("-s", r.From)
	tos := addrArgs("-d", r.To)
	var protoArgs [][]string
	switch r.Protocol {
	case "tcp", "udp":
		a := []string{"-p", r.Protocol}
		if r.Ports != "" {
			lo, hi, _ := topology.ParsePorts(r.Ports)
			port := strconv.Itoa(lo)
			if hi != lo {
				port += ":" + strconv.Itoa(hi)
			}
			a = append(a, "--dport", port)
		}
		protoArgs = [][]string{a}
	default:
		if r.Ports != "" {
			lo, hi, _ := topology.ParsePorts(r.Ports)
			port := strconv.Itoa(lo)
			if hi != lo {
				port += ":" + strconv.Itoa(hi)
			}
			protoArgs = [][]string{{"-p", "tcp", "--dport", port}, {"-p", "udp", "--dport", port}}
		} else {
			protoArgs = [][]string{nil}
		}
	}
	var out [][]string
	for _, f := range froms {
		for _, t := range tos {
			for _, pa := range protoArgs {
				args := append(append(append([]string{}, f...), t...), pa...)
				out = append(out, append(args, "-j", "ACCEPT"))
			}
		}
	}
	return out
}

func addrArgs(flag string, addrs []netip.Addr) [][]string {
	if len(addrs) == 0 {
		return [][]string{nil}
	}
	out := make([][]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, []string{flag, a.String() + "/32"})
	}
	return out
}

// shortID keeps chain names under iptables' 28 character limit.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// ChainName returns the main chain for a generation (A or B). Rules are
// written into the idle generation and then swapped in, so traffic never
// sees a half-built rule set.
func ChainName(gen int) string {
	return fmt.Sprintf("%s-%c", ChainPrefix, 'A'+rune(gen%2))
}
