#!/usr/bin/env bash
# End-to-end test: three FeatherProxy nodes, each a Docker-in-Docker
# container with its own dockerd, on a shared "wan" network.
#
#   node-a  relay, reachable
#   node-b  reachable
#   node-c  "behind NAT": cannot talk to node-b directly, relays via node-a
#
# Checks cross-node ping, relay, internal DNS, network policy, network
# isolation, the L4 proxy with PROXY protocol v2, detach and the API.
#
# Usage: test/e2e/run.sh [path/to/featherproxy]   (needs Docker, privileged)
set -euo pipefail

BIN=${1:-build/featherproxy}
BIN=$(readlink -f "$BIN")
DIND=${DIND_IMAGE:-docker:28-dind}
IMG=${TEST_IMAGE:-alpine:3.20}
NET=fp-e2e-wan
TOKEN=e2e0123456789abcdef0123456789abcdef
UA=11111111-1111-1111-1111-111111111111 # proxy (node-a, network mc)
UB=22222222-2222-2222-2222-222222222222 # lobby (node-b, network mc)
UC=33333333-3333-3333-3333-333333333333 # survival (node-c, network mc)
UD=44444444-4444-4444-4444-444444444444 # other (node-b, network other)
UE=55555555-5555-5555-5555-555555555555 # stranger (node-a, no network)
PASS=0
FAIL=0

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok() { printf '  \033[32mPASS\033[0m %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
check_not() { local name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
on() { local n=$1; shift; docker exec "fp-e2e-$n" "$@"; }
in_ct() { local n=$1 c=$2; shift 2; on "$n" docker exec "$c" "$@"; }

cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then return; fi
  for n in a b c; do docker rm -f "fp-e2e-$n" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  [ -n "${ROOTFS:-}" ] && rm -f "$ROOTFS"
  return 0
}
trap cleanup EXIT
cleanup

log "starting three nodes"
docker network create --subnet 172.31.250.0/24 "$NET" >/dev/null
docker image inspect "$IMG" >/dev/null 2>&1 || docker pull -q "$IMG" >/dev/null
ROOTFS=$(mktemp)
CID=$(docker create "$IMG" true)
docker export "$CID" >"$ROOTFS"
docker rm "$CID" >/dev/null
declare -A WAN=([a]=172.31.250.11 [b]=172.31.250.12 [c]=172.31.250.13)
for n in a b c; do
  docker run -d --privileged --name "fp-e2e-$n" --hostname "node-$n" \
    --network "$NET" --ip "${WAN[$n]}" -e DOCKER_TLS_CERTDIR= \
    -v "$BIN:/usr/local/bin/featherproxy:ro" "$DIND" --storage-driver=vfs >/dev/null
done
for n in a b c; do
  for _ in $(seq 60); do on "$n" docker info >/dev/null 2>&1 && break; sleep 1; done
  # The inner daemons have no registry access; import the root filesystem.
  docker exec -i "fp-e2e-$n" docker import - "$IMG" <"$ROOTFS" >/dev/null
done

log "node-c cannot reach node-b directly (simulated NAT)"
on c iptables -I OUTPUT -d "${WAN[b]}" -p udp -j DROP
on b iptables -I OUTPUT -d "${WAN[c]}" -p udp -j DROP

declare -A PUB
for n in a b c; do
  on "$n" mkdir -p /etc/featherproxy
  docker exec -i "fp-e2e-$n" sh -c "cat > /etc/featherproxy/config.yml" <<EOF
node_id: node-$n
api:
  host: 0.0.0.0
  port: 8443
  token: $TOKEN
wireguard:
  mode: ${WG_MODE:-auto}
dns:
  upstreams: []
EOF
  PUB[$n]=$(on "$n" featherproxy key)
  on "$n" sh -c 'featherproxy --debug > /var/log/featherproxy.log 2>&1 &'
done
for n in a b c; do
  for _ in $(seq 30); do curl -sf "http://${WAN[$n]}:8443/healthz" >/dev/null && break; sleep 1; done
done
MODE=$(curl -sf -H "Authorization: Bearer $TOKEN" "http://${WAN[a]}:8443/api/v1/system" | sed -n 's/.*"wireguard_mode":"\([a-z]*\)".*/\1/p')
log "wireguard mode on node-a: $MODE"

log "starting game server containers"
on a docker run -d --name $UA "$IMG" sleep infinity >/dev/null
on b docker run -d --name $UB "$IMG" sleep infinity >/dev/null
on c docker run -d --name $UC "$IMG" sleep infinity >/dev/null
on b docker run -d --name $UD "$IMG" sleep infinity >/dev/null
on a docker run -d --name $UE "$IMG" sleep infinity >/dev/null

TOPO=$(cat <<EOF
{
  "revision": 1,
  "mesh": {"subnet": "100.96.0.0/16"},
  "peers": [
    {"id": "node-a", "public_key": "${PUB[a]}", "endpoint": "${WAN[a]}:51830", "mesh_ip": "100.96.0.1", "relay": true},
    {"id": "node-b", "public_key": "${PUB[b]}", "endpoint": "${WAN[b]}:51830", "mesh_ip": "100.96.0.2"},
    {"id": "node-c", "public_key": "${PUB[c]}", "mesh_ip": "100.96.0.3", "via": "node-a"}
  ],
  "networks": [
    {"id": "mc", "name": "Minecraft", "subnet": "10.200.0.0/16", "policy": "deny",
     "slices": {"node-a": "10.200.1.0/24", "node-b": "10.200.2.0/24", "node-c": "10.200.3.0/24"},
     "rules": [
       {"from": "proxy", "to": "*", "protocol": "tcp", "ports": "25565"},
       {"from": "*", "to": "proxy", "protocol": "tcp", "ports": "25565"}
     ],
     "members": [
       {"server_uuid": "$UA", "alias": "proxy", "node_id": "node-a", "ip": "10.200.1.10"},
       {"server_uuid": "$UB", "alias": "lobby", "node_id": "node-b", "ip": "10.200.2.10"},
       {"server_uuid": "$UC", "alias": "survival", "node_id": "node-c", "ip": "10.200.3.10"}
     ]},
    {"id": "other", "subnet": "10.210.0.0/16",
     "slices": {"node-b": "10.210.2.0/24"},
     "members": [{"server_uuid": "$UD", "node_id": "node-b", "ip": "10.210.2.10"}]}
  ],
  "proxies": [
    {"id": "edge", "node_id": "node-b", "protocol": "tcp", "listen": "0.0.0.0:25577",
     "target": "proxy.mc.internal:25565", "proxy_protocol": true}
  ]
}
EOF
)

log "pushing topology to every node"
for n in a b c; do
  code=$(curl -s -o /tmp/fp-e2e-put -w '%{http_code}' -X PUT -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' --data "$TOPO" "http://${WAN[$n]}:8443/api/v1/topology")
  if [ "$code" = 200 ]; then ok "node-$n accepted topology"; else bad "node-$n topology: $code $(cat /tmp/fp-e2e-put)"; fi
done

log "waiting for handshakes"
for _ in $(seq 20); do
  in_ct a $UA ping -c1 -W1 10.200.2.10 >/dev/null 2>&1 && break
  sleep 1
done

log "connectivity"
check "proxy (node-a) pings lobby (node-b) across the mesh" in_ct a $UA ping -c2 -W2 10.200.2.10
check "lobby (node-b) pings proxy (node-a)" in_ct b $UB ping -c2 -W2 10.200.1.10
check "survival (node-c, relayed) pings proxy (node-a)" in_ct c $UC ping -c2 -W3 10.200.1.10
check "lobby (node-b) pings survival (node-c) through the relay" in_ct b $UB ping -c2 -W3 10.200.3.10
check_not "node-b has no direct WireGuard peer for node-c" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' http://${WAN[b]}:8443/api/v1/peers | grep -q '${PUB[c]}'"

log "internal dns"
check "lobby.mc.internal resolves from proxy" sh -c "docker exec fp-e2e-a docker exec $UA nslookup lobby.mc.internal 10.200.1.1 | grep -q 10.200.2.10"
check "<uuid>.internal resolves from survival" sh -c "docker exec fp-e2e-c docker exec $UC nslookup $UA.internal 10.200.3.1 | grep -q 10.200.1.10"
check_not "other network cannot resolve mc names" sh -c "docker exec fp-e2e-b docker exec $UD nslookup lobby.mc.internal 10.210.2.1 | grep -q 10.200.2.10"

log "policy (mc is deny-by-default, tcp 25565 to and from proxy allowed)"
in_ct b $UB sh -c 'while true; do echo lobby-ok | nc -l -p 25565; done >/dev/null 2>&1 &'
in_ct b $UB sh -c 'while true; do echo lobby-26 | nc -l -p 25566; done >/dev/null 2>&1 &'
in_ct c $UC sh -c 'while true; do echo survival-ok | nc -l -p 25565; done >/dev/null 2>&1 &'
sleep 1
check "proxy reaches lobby:25565" sh -c "docker exec fp-e2e-a docker exec $UA sh -c 'nc -w3 10.200.2.10 25565 </dev/null' | grep -q lobby-ok"
check "proxy reaches lobby by name" sh -c "docker exec fp-e2e-a docker exec $UA sh -c 'nc -w3 \$(nslookup lobby.mc.internal 10.200.1.1 | awk \"/^Address/ && !/#/ {print \\\$2}\" | tail -1) 25565 </dev/null' | grep -q lobby-ok"
check_not "proxy blocked on lobby:25566 (not in rules)" sh -c "docker exec fp-e2e-a docker exec $UA sh -c 'nc -w3 10.200.2.10 25566 </dev/null' | grep -q lobby-26"
check_not "survival blocked on lobby:25565 (only proxy may)" sh -c "docker exec fp-e2e-c docker exec $UC sh -c 'nc -w3 10.200.2.10 25565 </dev/null' | grep -q lobby-ok"

log "isolation"
check_not "other-network server cannot reach mc" in_ct b $UD ping -c1 -W2 10.200.2.10
check_not "server outside any network cannot reach mc members" in_ct a $UE ping -c1 -W2 10.200.2.10
check_not "mc members get no default route through the private network" sh -c "docker exec fp-e2e-a docker exec $UA ip route | grep -q 'default via 10.200'"

log "l4 proxy with PROXY protocol v2 (node-b:25577 -> proxy.mc.internal:25565 on node-a)"
in_ct a $UA sh -c 'nc -l -p 25565 > /tmp/pp.bin 2>/dev/null &'
sleep 1
echo hello-through-edge | timeout 5 nc -w2 "${WAN[b]}" 25577 >/dev/null 2>&1 || true
sleep 1
HDR=$(in_ct a $UA sh -c 'head -c 12 /tmp/pp.bin | od -An -tx1 | tr -d " \n"' || true)
check "backend got the PROXY v2 signature" test "$HDR" = "0d0a0d0a000d0a515549540a"
BODY=$(in_ct a $UA sh -c 'dd if=/tmp/pp.bin bs=1 skip=28 2>/dev/null' || true)
check "backend got the payload right after the 28-byte header (got '$BODY')" test "$BODY" = "hello-through-edge"
SRC=$(in_ct a $UA sh -c 'dd if=/tmp/pp.bin bs=1 skip=16 count=4 2>/dev/null | od -An -tu1 | tr -s " " "."' | sed 's/^\.//;s/\.$//' || true)
check "PROXY header carries the client address (got $SRC)" test "$SRC" = "$(docker network inspect $NET -f '{{(index .IPAM.Config 0).Gateway}}')"

log "api"
check "healthz ok on every node" sh -c "for ip in ${WAN[a]} ${WAN[b]} ${WAN[c]}; do curl -sf http://\$ip:8443/healthz | grep -q '\"ok\"' || exit 1; done"
check "metrics exported" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' http://${WAN[a]}:8443/metrics | grep -q featherproxy_topology_revision"
check "server info has FEATHERPROXY_IP" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' http://${WAN[a]}:8443/api/v1/servers/$UA | grep -q '\"FEATHERPROXY_IP\":\"10.200.1.10\"'"
check "peers report a handshake" sh -c "curl -sf -H 'Authorization: Bearer $TOKEN' http://${WAN[b]}:8443/api/v1/peers | grep -q '\"connected\":true'"

log "detach and reattach"
curl -sf -X DELETE -H "Authorization: Bearer $TOKEN" "http://${WAN[b]}:8443/api/v1/servers/$UB" >/dev/null
check_not "lobby is off the network after detach" sh -c "docker exec fp-e2e-b docker network inspect featherproxy_mc | grep -q $UB"
curl -sf -X POST -H "Authorization: Bearer $TOKEN" "http://${WAN[b]}:8443/api/v1/servers/$UB/attach" >/dev/null
check "attach puts lobby back with its address" sh -c "docker exec fp-e2e-b docker network inspect featherproxy_mc | grep -q 10.200.2.10"

log "a restarted container is reattached automatically"
on b docker rm -f $UB >/dev/null
on b docker run -d --name $UB "$IMG" sleep infinity >/dev/null
sleep 3
check "new lobby container got 10.200.2.10 without an API call" sh -c "docker exec fp-e2e-b docker network inspect featherproxy_mc | grep -q 10.200.2.10"

log "agent restart keeps the topology"
on a pkill featherproxy || true
sleep 2
on a sh -c 'featherproxy > /var/log/featherproxy.log 2>&1 &'
for _ in $(seq 20); do in_ct b $UB ping -c1 -W1 10.200.1.10 >/dev/null 2>&1 && break; sleep 1; done
check "mesh works again after node-a restarts (topology loaded from disk)" in_ct b $UB ping -c2 -W2 10.200.1.10

echo
echo "passed: $PASS  failed: $FAIL"
if [ "$FAIL" -ne 0 ]; then
  for n in a b c; do echo "--- node-$n log (tail)"; on "$n" tail -n 30 /var/log/featherproxy.log || true; done
  exit 1
fi
