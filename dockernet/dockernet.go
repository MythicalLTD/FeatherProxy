// Package dockernet keeps one Docker bridge network per private network on
// this node and connects member containers to it with their assigned
// address.
//
// Each bridge network spans the whole private subnet (e.g. 10.200.0.0/16)
// but only hands out addresses from this node's slice (e.g. 10.200.1.0/24).
// Containers therefore believe every member is on-link. Proxy ARP on the
// bridge answers for members on other nodes, and the host routes those
// packets into the WireGuard interface. The networks are internal (no
// default route, no masquerade), so a container's internet traffic keeps
// using its normal FeatherWings network.
package dockernet

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/docker/docker/errdefs"

	"github.com/mythicalltd/featherproxy/topology"
)

const (
	// LabelManaged marks networks FeatherProxy owns.
	LabelManaged = "featherproxy.managed"
	// LabelNetwork holds the private network id.
	LabelNetwork = "featherproxy.network"
	// LabelSlice holds the slice the network was created with.
	LabelSlice = "featherproxy.slice"
	// LabelSubnet holds the subnet the network was created with.
	LabelSubnet = "featherproxy.subnet"
)

// Options configures the manager.
type Options struct {
	NetworkPrefix string
	BridgePrefix  string
	MTU           int
}

// Manager talks to Docker.
type Manager struct {
	cli  *client.Client
	opts Options
	mu   sync.Mutex
}

// New connects to the Docker socket.
func New(host string, opts Options) (*Manager, error) {
	cli, err := client.NewClientWithOpts(client.WithHost(host), client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, err
	}
	return &Manager{cli: cli, opts: opts}, nil
}

// Client exposes the Docker client for the event watcher.
func (m *Manager) Client() *client.Client { return m.cli }

// NetworkName is the Docker network name of a private network.
func (m *Manager) NetworkName(id string) string { return m.opts.NetworkPrefix + id }

// BridgeName is the Linux bridge name of a private network. Linux limits
// interface names to 15 characters, so the id is hashed.
func (m *Manager) BridgeName(id string) string {
	sum := sha1.Sum([]byte(id))
	n := 15 - len(m.opts.BridgePrefix)
	return m.opts.BridgePrefix + hex.EncodeToString(sum[:])[:n]
}

// SyncNetworks creates, fixes and removes Docker networks so there is
// exactly one per local network.
func (m *Manager) SyncNetworks(ctx context.Context, locals []topology.LocalNetwork) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, err := m.cli.NetworkList(ctx, network.ListOptions{Filters: filters.NewArgs(filters.Arg("label", LabelManaged+"=true"))})
	if err != nil {
		return fmt.Errorf("list networks: %w", err)
	}
	byName := map[string]network.Summary{}
	for _, n := range existing {
		byName[n.Name] = n
	}
	want := map[string]bool{}
	for _, l := range locals {
		name := m.NetworkName(l.Network.ID)
		want[name] = true
		if cur, ok := byName[name]; ok {
			if cur.Labels[LabelSlice] == l.Slice.String() && cur.Labels[LabelSubnet] == l.Subnet.String() {
				if err := m.tuneBridge(l.Network.ID); err != nil {
					return err
				}
				continue
			}
			log.WithField("network", l.Network.ID).Info("slice changed, recreating docker network")
			if err := m.removeNetwork(ctx, cur.ID); err != nil {
				return err
			}
		}
		if err := m.createNetwork(ctx, l); err != nil {
			return err
		}
	}
	for name, n := range byName {
		if !want[name] {
			log.WithField("network", n.Labels[LabelNetwork]).Info("removing docker network no longer on this node")
			if err := m.removeNetwork(ctx, n.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) createNetwork(ctx context.Context, l topology.LocalNetwork) error {
	internal := true
	_, err := m.cli.NetworkCreate(ctx, m.NetworkName(l.Network.ID), network.CreateOptions{
		Driver:   "bridge",
		Internal: internal,
		IPAM: &network.IPAM{
			Driver: "default",
			Config: []network.IPAMConfig{{
				Subnet:  l.Subnet.String(),
				IPRange: l.Slice.String(),
				Gateway: l.Gateway.String(),
			}},
		},
		Options: map[string]string{
			"com.docker.network.bridge.name":                 m.BridgeName(l.Network.ID),
			"com.docker.network.bridge.enable_ip_masquerade": "false",
			"com.docker.network.bridge.enable_icc":           "true",
			"com.docker.network.driver.mtu":                  fmt.Sprint(m.opts.MTU),
		},
		Labels: map[string]string{
			LabelManaged: "true",
			LabelNetwork: l.Network.ID,
			LabelSlice:   l.Slice.String(),
			LabelSubnet:  l.Subnet.String(),
		},
	})
	if err != nil {
		return fmt.Errorf("create docker network for %s: %w", l.Network.ID, err)
	}
	return m.tuneBridge(l.Network.ID)
}

// tuneBridge turns on proxy ARP so containers can reach members on other
// nodes, which they believe are on the same link.
func (m *Manager) tuneBridge(id string) error {
	path := "/proc/sys/net/ipv4/conf/" + m.BridgeName(id) + "/proxy_arp"
	if err := os.WriteFile(path, []byte("1"), 0o644); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // bridge not created yet; next sync retries
		}
		return fmt.Errorf("enable proxy arp on %s: %w", m.BridgeName(id), err)
	}
	return nil
}

func (m *Manager) removeNetwork(ctx context.Context, id string) error {
	n, err := m.cli.NetworkInspect(ctx, id, network.InspectOptions{})
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		return err
	}
	for cid := range n.Containers {
		if err := m.cli.NetworkDisconnect(ctx, id, cid, true); err != nil && !errdefs.IsNotFound(err) {
			return fmt.Errorf("disconnect %s: %w", cid, err)
		}
	}
	if err := m.cli.NetworkRemove(ctx, id); err != nil && !errdefs.IsNotFound(err) {
		return fmt.Errorf("remove network: %w", err)
	}
	return nil
}

// Attachment is a container connected to a private network.
type Attachment struct {
	Network    string `json:"network"`
	ServerUUID string `json:"server_uuid"`
	Container  string `json:"container"`
	IP         string `json:"ip"`
}

// Desired is the membership the agent wants for one local network.
type Desired struct {
	NetworkID string
	Members   []topology.Member
}

// SyncMembers connects every local member's container with its address and
// disconnects containers that are no longer members. Containers that do not
// exist yet are skipped; the event watcher attaches them when they appear.
func (m *Manager) SyncMembers(ctx context.Context, desired []Desired) ([]Attachment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []Attachment
	var errs []error
	for _, d := range desired {
		netName := m.NetworkName(d.NetworkID)
		n, err := m.cli.NetworkInspect(ctx, netName, network.InspectOptions{})
		if err != nil {
			errs = append(errs, fmt.Errorf("inspect %s: %w", netName, err))
			continue
		}
		want := map[string]topology.Member{}
		for _, mem := range d.Members {
			want[strings.ToLower(mem.ServerUUID)] = mem
		}
		// Disconnect strangers and members with a stale address.
		for cid, ep := range n.Containers {
			mem, ok := want[strings.ToLower(ep.Name)]
			ip, _ := netip.ParsePrefix(ep.IPv4Address)
			if ok && ip.Addr().String() == mem.IP {
				continue
			}
			if err := m.cli.NetworkDisconnect(ctx, n.ID, cid, true); err != nil && !errdefs.IsNotFound(err) {
				errs = append(errs, err)
			}
		}
		n, err = m.cli.NetworkInspect(ctx, n.ID, network.InspectOptions{})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		connected := map[string]string{}
		for cid, ep := range n.Containers {
			connected[strings.ToLower(ep.Name)] = cid
		}
		for _, mem := range d.Members {
			key := strings.ToLower(mem.ServerUUID)
			if cid, ok := connected[key]; ok {
				out = append(out, Attachment{Network: d.NetworkID, ServerUUID: mem.ServerUUID, Container: cid, IP: mem.IP})
				continue
			}
			c, err := m.findContainer(ctx, mem.ServerUUID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if c == "" {
				continue
			}
			if err := m.connect(ctx, n.ID, c, d.NetworkID, mem); err != nil {
				errs = append(errs, err)
				continue
			}
			out = append(out, Attachment{Network: d.NetworkID, ServerUUID: mem.ServerUUID, Container: c, IP: mem.IP})
		}
	}
	return out, errors.Join(errs...)
}

func (m *Manager) connect(ctx context.Context, netID, containerID, networkID string, mem topology.Member) error {
	aliases := []string{strings.ToLower(mem.ServerUUID)}
	if mem.Alias != "" {
		aliases = append(aliases, mem.Alias)
	}
	err := m.cli.NetworkConnect(ctx, netID, containerID, &network.EndpointSettings{
		IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: mem.IP},
		Aliases:    aliases,
	})
	if err != nil {
		return fmt.Errorf("connect %s to %s: %w", mem.ServerUUID, networkID, err)
	}
	log.WithFields(log.Fields{"server": mem.ServerUUID, "network": networkID, "ip": mem.IP}).Info("attached container to private network")
	return nil
}

// findContainer returns the id of the container for a server. FeatherWings
// names containers after the server UUID.
func (m *Manager) findContainer(ctx context.Context, uuid string) (string, error) {
	c, err := m.cli.ContainerInspect(ctx, uuid)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return "", nil
		}
		return "", err
	}
	return c.ID, nil
}

// ContainerName returns the name of a container by id, without the slash.
func (m *Manager) ContainerName(ctx context.Context, id string) (string, error) {
	c, err := m.cli.ContainerInspect(ctx, id)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(c.Name, "/"), nil
}

// DetachAll disconnects a server's container from every managed network.
func (m *Manager) DetachAll(ctx context.Context, uuid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, err := m.cli.NetworkList(ctx, network.ListOptions{Filters: filters.NewArgs(filters.Arg("label", LabelManaged+"=true"))})
	if err != nil {
		return err
	}
	cid, err := m.findContainer(ctx, uuid)
	if err != nil || cid == "" {
		return err
	}
	for _, n := range existing {
		if err := m.cli.NetworkDisconnect(ctx, n.ID, cid, true); err != nil && !errdefs.IsNotFound(err) && !strings.Contains(err.Error(), "is not connected") {
			return err
		}
	}
	return nil
}

// Teardown removes every managed network.
func (m *Manager) Teardown(ctx context.Context) error {
	return m.SyncNetworks(ctx, nil)
}

// Ping checks the Docker daemon.
func (m *Manager) Ping(ctx context.Context) error {
	_, err := m.cli.Ping(ctx)
	return err
}

// Watch calls onChange whenever a container is created, started or
// destroyed, so new FeatherWings containers are attached without waiting
// for the next periodic reconcile. It reconnects when Docker restarts.
func (m *Manager) Watch(ctx context.Context, onChange func()) {
	for ctx.Err() == nil {
		msgs, errs := m.cli.Events(ctx, events.ListOptions{Filters: filters.NewArgs(
			filters.Arg("type", "container"),
			filters.Arg("event", "create"),
			filters.Arg("event", "start"),
			filters.Arg("event", "destroy"),
		)})
		func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-msgs:
					onChange()
				case err := <-errs:
					if err != nil && ctx.Err() == nil {
						log.WithField("error", err).Debug("docker event stream ended, reconnecting")
					}
					return
				}
			}
		}()
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
			// Docker may have restarted and dropped our networks.
			onChange()
		}
	}
}
