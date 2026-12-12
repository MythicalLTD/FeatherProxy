# FeatherProxy

Private networks between FeatherWings nodes. Game server containers on
different nodes talk to each other over an encrypted WireGuard mesh, by
private IP or by name (`lobby.mc.internal`), without exposing backend ports to
the internet. Optional L4 proxies forward a public port to a private member,
with PROXY protocol v2 so Velocity, BungeeCord or HAProxy see the player's
real address.

FeatherPanel is the control plane. It pushes a **topology** document to the
FeatherProxy agent on every node; each agent reconciles its own machine to it.

```
             FeatherPanel  ──PUT /api/v1/topology──▶  every node
                                                    │
   node-a                                           ▼          node-b
 ┌───────────────────────────────┐        ┌───────────────────────────────┐
 │ proxy  10.200.1.10            │        │ lobby  10.200.2.10            │
 │   │ (docker net featherproxy_mc)        │   │                           │
 │ fpbr-… 10.200.1.1  dns :53    │        │ fpbr-… 10.200.2.1  dns :53    │
 │   │ proxy-arp, routes          │        │   │                           │
 │ fp0 100.96.0.1 ◀══ WireGuard ═══════════▶ fp0 100.96.0.2               │
 └───────────────────────────────┘        └───────────────────────────────┘
```

## How it works

- **Mesh**: one WireGuard interface (`fp0`) per node, kernel module when
  available, otherwise wireguard-go in userspace. Each peer's AllowedIPs are
  its mesh address plus its network slices. Nodes that cannot be reached
  directly (`via: <relay>`) are reached through a peer marked `relay: true`.
- **Networks**: each private network has a subnet (e.g. `10.200.0.0/16`) and
  a slice per node (e.g. `10.200.1.0/24`). On each node the agent creates an
  internal Docker bridge network spanning the whole subnet but handing out
  addresses only from its slice. Proxy ARP on the bridge plus host routes send
  traffic for other slices into `fp0`. The network is `internal`: no default
  route and no masquerade, so a container's internet traffic keeps using its
  normal Wings network and source addresses are preserved end to end.
- **Firewall**: rules live in `FEATHERPROXY-A`/`-B` chains (swapped
  atomically on each change), hooked into `DOCKER-USER`. Traffic from the
  tunnel only enters a bridge when source and destination are in that
  network's subnet; nothing else enters or leaves the tunnel. A network's
  `policy: deny` plus `rules` gives per-port ACLs between members.
- **DNS**: a resolver on each bridge gateway answers `<uuid>.internal`,
  `<uuid>.<network>.internal` and `<alias>.<network>.internal`, only for
  networks the asking container belongs to. Other names go to `upstreams`.
- **Containers**: FeatherWings names containers after the server UUID; the
  agent connects each local member with its fixed address, disconnects
  containers that are no longer members, and watches Docker events so a
  recreated container is reattached immediately.

## Install

FeatherProxy is published to the MythicalSystems apt repository in two
channels: `featherproxy` (releases from `v*` tags) and `featherproxy-dev`
(a build of every push to `main`). They conflict, so installing one replaces
the other.

If the node already has the repository for FeatherWings, skip to the install
step. Otherwise add the key and the repository:

```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl gnupg
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://apt.mythicalsystems.org/repository/keys/public.gpg \
  | sudo gpg --dearmor -o /etc/apt/keyrings/mythicalsystems.gpg
sudo chmod a+r /etc/apt/keyrings/mythicalsystems.gpg
ARCH="$(dpkg --print-architecture)"
echo "deb [arch=${ARCH} signed-by=/etc/apt/keyrings/mythicalsystems.gpg] https://apt.mythicalsystems.org/repository/MythicalSystems/ stable main" \
  | sudo tee /etc/apt/sources.list.d/mythicalsystems.list
```

Install a channel:

```bash
sudo apt-get update
sudo apt-get install -y featherproxy        # releases
# or
sudo apt-get install -y featherproxy-dev    # nightly
```

Then put the node's configuration in `/etc/featherproxy/config.yml` (FeatherPanel
shows it under Admin > Private networks > Mesh nodes; an annotated example is in
`/usr/share/doc/featherproxy/config.example.yml`) and start the agent:

```bash
sudo systemctl enable --now featherproxy
```

Upgrades keep the configuration and restart the service:

```bash
sudo apt-get update && sudo apt-get install --only-upgrade featherproxy
```

### From source

```bash
make build
install -m 0755 build/featherproxy_linux_amd64 /usr/local/bin/featherproxy
mkdir -p /etc/featherproxy && cp config.example.yml /etc/featherproxy/config.yml
# set node_id, then:
featherproxy key        # prints the WireGuard public key for the panel
cp contrib/systemd/featherproxy.service /etc/systemd/system/
systemctl enable --now featherproxy
```

`./scripts/build-deb.sh` builds the `.deb` packages locally (needs
[nfpm](https://nfpm.goreleaser.com/); `PACKAGE_CHANNEL=dev` for
`featherproxy-dev`).

Open UDP `51830` between nodes. The API listens on `127.0.0.1:8443` by
default; set `api.host` to reach it from the panel (and enable `api.ssl`).

## API

All `/api/v1` routes need `Authorization: Bearer <api.token>` (or an HS256 JWT
with `exp`, signed with `api.jwt_secret`).

| Method | Path | Use |
| --- | --- | --- |
| GET | `/healthz` | no auth; 503 when the last reconcile failed |
| GET | `/metrics` | Prometheus metrics (auth unless `metrics_public`) |
| GET | `/api/v1/system` | version, node id, public key, WireGuard mode, capabilities |
| GET/PUT | `/api/v1/topology` | read or replace the topology (400 invalid, 409 older revision, 202 stored but partly failed) |
| GET | `/api/v1/peers` | WireGuard peers, handshakes, traffic |
| GET | `/api/v1/networks` | local networks and attached containers |
| GET | `/api/v1/servers/{uuid}` | a server's networks, `FEATHERPROXY_*` env and DNS for Wings |
| POST | `/api/v1/servers/{uuid}/attach` | attach the server's container now |
| DELETE | `/api/v1/servers/{uuid}` | detach the container from every network |
| GET | `/api/v1/proxies` | L4 proxy status |

With `panel.url` set, the agent also pulls
`GET {panel.url}/api/remote/featherproxy/topology?node=<id>&revision=<n>`
(`304` when unchanged), so a node that missed a push catches up.

### Topology

```json
{
  "revision": 7,
  "mesh": {"subnet": "100.96.0.0/16"},
  "peers": [
    {"id": "node-a", "public_key": "…", "endpoint": "203.0.113.1:51830", "mesh_ip": "100.96.0.1", "relay": true},
    {"id": "node-b", "public_key": "…", "endpoint": "203.0.113.2:51830", "mesh_ip": "100.96.0.2"},
    {"id": "node-c", "public_key": "…", "mesh_ip": "100.96.0.3", "via": "node-a"}
  ],
  "networks": [{
    "id": "mc", "name": "Minecraft", "subnet": "10.200.0.0/16",
    "slices": {"node-a": "10.200.1.0/24", "node-b": "10.200.2.0/24", "node-c": "10.200.3.0/24"},
    "policy": "deny",
    "rules": [{"from": "proxy", "to": "*", "protocol": "tcp", "ports": "25565"}],
    "members": [
      {"server_uuid": "…", "alias": "proxy", "node_id": "node-a", "ip": "10.200.1.10"},
      {"server_uuid": "…", "alias": "lobby", "node_id": "node-b", "ip": "10.200.2.10"}
    ]
  }],
  "proxies": [
    {"id": "edge", "node_id": "node-a", "protocol": "tcp", "listen": "0.0.0.0:25577",
     "target": "proxy.mc.internal:25565", "proxy_protocol": true}
  ]
}
```

The first address of a slice is the node's gateway (DNS, host traffic) and
cannot be given to a member. A proxy's target network needs a slice on the
proxy's node so replies come back over the private network.

## Development

```bash
make test   # unit tests
make e2e    # 3 nodes in Docker-in-Docker: mesh, relay, DNS, policy,
            # isolation, PROXY v2, detach/reattach, restart (29 checks)
```
