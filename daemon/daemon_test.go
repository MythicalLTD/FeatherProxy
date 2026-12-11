package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherproxy/dockernet"
	"github.com/mythicalltd/featherproxy/firewall"
	"github.com/mythicalltd/featherproxy/internal/testutil"
	"github.com/mythicalltd/featherproxy/topology"
	"github.com/mythicalltd/featherproxy/wg"
)

type fakeTunnel struct{ cfg wg.Config }

func (f *fakeTunnel) Name() string                     { return "fp0" }
func (f *fakeTunnel) Mode() string                     { return "fake" }
func (f *fakeTunnel) Apply(c wg.Config) error          { f.cfg = c; return nil }
func (f *fakeTunnel) Status() ([]wg.PeerStatus, error) { return nil, nil }
func (f *fakeTunnel) Close() error                     { return nil }

type fakeFW struct{ plan firewall.Plan }

func (f *fakeFW) Apply(p firewall.Plan) error { f.plan = p; return nil }

type fakeDocker struct {
	locals  []topology.LocalNetwork
	desired []dockernet.Desired
}

func (f *fakeDocker) SyncNetworks(_ context.Context, l []topology.LocalNetwork) error {
	f.locals = l
	return nil
}
func (f *fakeDocker) SyncMembers(_ context.Context, d []dockernet.Desired) ([]dockernet.Attachment, error) {
	f.desired = d
	var out []dockernet.Attachment
	for _, dd := range d {
		for _, m := range dd.Members {
			out = append(out, dockernet.Attachment{Network: dd.NetworkID, ServerUUID: m.ServerUUID, IP: m.IP})
		}
	}
	return out, nil
}
func (f *fakeDocker) DetachAll(context.Context, string) error { return nil }
func (f *fakeDocker) BridgeName(id string) string            { return "fpbr-" + id }
func (f *fakeDocker) Ping(context.Context) error             { return nil }

func setup(t *testing.T) (*Daemon, *fakeTunnel, *fakeFW, *fakeDocker, *topology.Topology) {
	priv, pub := testutil.Key()
	_, pubB := testutil.Key()
	tp := &topology.Topology{
		Revision: 3,
		Mesh:     topology.Mesh{Subnet: "100.96.0.0/16"},
		Peers: []topology.Peer{
			{ID: "node-a", PublicKey: pub, Endpoint: "198.51.100.1:51830", MeshIP: "100.96.0.1"},
			{ID: "node-b", PublicKey: pubB, Endpoint: "198.51.100.2:51830", MeshIP: "100.96.0.2"},
		},
		Networks: []topology.Network{{
			ID: "mc", Subnet: "10.200.0.0/16", Policy: topology.PolicyDeny,
			Slices: map[string]string{"node-a": "10.200.1.0/24", "node-b": "10.200.2.0/24"},
			Rules:  []topology.Rule{{From: "proxy", To: "lobby", Protocol: "tcp", Ports: "25565"}, {From: "ghost", To: "*", Protocol: "any"}},
			Members: []topology.Member{
				{ServerUUID: "11111111-1111-1111-1111-111111111111", Alias: "proxy", NodeID: "node-a", IP: "10.200.1.10"},
				{ServerUUID: "22222222-2222-2222-2222-222222222222", Alias: "lobby", NodeID: "node-b", IP: "10.200.2.10"},
			},
		}},
		Proxies: []topology.Proxy{{ID: "edge", NodeID: "node-b", Protocol: "tcp", Listen: "0.0.0.0:25577", Target: "proxy.mc.internal:25565"}},
	}
	tun, fw, dk := &fakeTunnel{}, &fakeFW{}, &fakeDocker{}
	d := New(Options{NodeID: "node-a", PrivateKey: priv, PublicKey: pub, ListenPort: 51830, StatePath: filepath.Join(t.TempDir(), "topology.json"), DNSEnabled: true, DNSDomain: "internal"}, tun, fw, dk, nil, nil)
	return d, tun, fw, dk, tp
}

func TestApplyReconcilesEverything(t *testing.T) {
	d, tun, fw, dk, tp := setup(t)
	require.NoError(t, d.Apply(context.Background(), tp))

	require.Equal(t, "100.96.0.1/16", tun.cfg.Address.String())
	require.Len(t, tun.cfg.Peers, 1)
	require.Equal(t, "node-b", tun.cfg.Peers[0].ID)
	require.Len(t, tun.cfg.Routes, 1)
	require.Equal(t, "10.200.2.0/24", tun.cfg.Routes[0].Dst.String())
	require.Equal(t, "10.200.1.1", tun.cfg.Routes[0].Src.String())

	require.Len(t, dk.locals, 1)
	require.Len(t, dk.desired[0].Members, 1)
	require.Equal(t, "proxy", dk.desired[0].Members[0].Alias)

	require.Len(t, fw.plan.Bridges, 1)
	require.Equal(t, "fpbr-mc", fw.plan.Bridges[0].Interface)
	// The rule naming an unknown member is dropped, the other resolved.
	require.Len(t, fw.plan.Bridges[0].Rules, 1)
	require.Equal(t, "10.200.1.10", fw.plan.Bridges[0].Rules[0].From[0].String())

	require.Len(t, d.Attachments(), 1)
}

func TestApplyRejectsStaleAndForeign(t *testing.T) {
	d, _, _, _, tp := setup(t)
	require.NoError(t, d.Apply(context.Background(), tp))
	old := *tp
	old.Revision = 2
	require.ErrorIs(t, d.Apply(context.Background(), &old), ErrStale)

	other := *tp
	other.Revision = 9
	other.Peers = append([]topology.Peer(nil), tp.Peers...)
	_, wrong := testutil.Key()
	other.Peers[0].PublicKey = wrong
	require.ErrorContains(t, d.Apply(context.Background(), &other), "does not match")
}

func TestStatePersistsAcrossRestart(t *testing.T) {
	d, _, _, _, tp := setup(t)
	require.NoError(t, d.Apply(context.Background(), tp))
	tun2 := &fakeTunnel{}
	d2 := New(d.opts, tun2, &fakeFW{}, &fakeDocker{}, nil, nil)
	require.NoError(t, d2.LoadState(context.Background()))
	require.Equal(t, int64(3), d2.Topology().Revision)
	require.Len(t, tun2.cfg.Peers, 1)
}

func TestServerInfo(t *testing.T) {
	d, _, _, _, tp := setup(t)
	require.NoError(t, d.Apply(context.Background(), tp))
	info := d.Server("11111111-1111-1111-1111-111111111111", func(id string) string { return "featherproxy_" + id })
	require.Len(t, info.Networks, 1)
	require.Equal(t, "10.200.1.10", info.Env["FEATHERPROXY_IP"])
	require.Equal(t, "proxy.mc.internal", info.Env["FEATHERPROXY_HOSTNAME"])
	require.Equal(t, "10.200.1.1", info.Env["FEATHERPROXY_DNS"])
	require.Equal(t, "10.200.1.10", info.Env["FEATHERPROXY_IP_MC"])
	require.Equal(t, []string{"10.200.1.1"}, info.DNS)
	require.Equal(t, "featherproxy_mc", info.Networks[0].Docker)

	// A server on another node has nothing here.
	require.Empty(t, d.Server("22222222-2222-2222-2222-222222222222", nil).Networks)
}

func TestPollPanel(t *testing.T) {
	d, tun, _, _, tp := setup(t)
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		require.Equal(t, PanelTopologyPath, r.URL.Path)
		require.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
		require.Equal(t, "node-a", r.URL.Query().Get("node"))
		if r.URL.Query().Get("revision") == "3" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = jsonEncode(w, map[string]any{"success": true, "data": tp})
	}))
	defer srv.Close()
	u := mustURL(srv.URL + PanelTopologyPath)
	require.NoError(t, d.pullOnce(context.Background(), srv.Client(), u, "secret"))
	require.Equal(t, int64(3), d.Topology().Revision)
	require.Len(t, tun.cfg.Peers, 1)
	require.NoError(t, d.pullOnce(context.Background(), srv.Client(), u, "secret"))
	require.Equal(t, 2, calls)
}
