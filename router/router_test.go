package router

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherproxy/daemon"
	"github.com/mythicalltd/featherproxy/internal/testutil"
	"github.com/mythicalltd/featherproxy/topology"
)

const token = "0123456789abcdef0123456789abcdef"

func newAPI(t *testing.T) (http.Handler, string) {
	priv, pub := testutil.Key()
	d := daemon.New(daemon.Options{NodeID: "node-a", PrivateKey: priv, PublicKey: pub, StatePath: filepath.Join(t.TempDir(), "t.json")}, nil, nil, nil, nil, nil)
	return New(d, Options{Token: token, JWTSecret: "panel-secret"}), pub
}

func do(h http.Handler, method, path, auth string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestAuth(t *testing.T) {
	h, _ := newAPI(t)
	require.Equal(t, http.StatusOK, do(h, "GET", "/healthz", "", nil).Code)
	require.Equal(t, http.StatusUnauthorized, do(h, "GET", "/api/v1/system", "", nil).Code)
	require.Equal(t, http.StatusForbidden, do(h, "GET", "/api/v1/system", "wrong", nil).Code)
	require.Equal(t, http.StatusOK, do(h, "GET", "/api/v1/system", token, nil).Code)
	require.Equal(t, http.StatusUnauthorized, do(h, "GET", "/metrics", "", nil).Code)

	alg := jwt.NewHS256([]byte("panel-secret"))
	good, _ := jwt.Sign(jwt.Payload{ExpirationTime: jwt.NumericDate(time.Now().Add(time.Minute))}, alg)
	require.Equal(t, http.StatusOK, do(h, "GET", "/api/v1/system", string(good), nil).Code)
	expired, _ := jwt.Sign(jwt.Payload{ExpirationTime: jwt.NumericDate(time.Now().Add(-time.Minute))}, alg)
	require.Equal(t, http.StatusForbidden, do(h, "GET", "/api/v1/system", string(expired), nil).Code)
	noExp, _ := jwt.Sign(jwt.Payload{}, alg)
	require.Equal(t, http.StatusForbidden, do(h, "GET", "/api/v1/system", string(noExp), nil).Code)
	other, _ := jwt.Sign(jwt.Payload{ExpirationTime: jwt.NumericDate(time.Now().Add(time.Minute))}, jwt.NewHS256([]byte("x")))
	require.Equal(t, http.StatusForbidden, do(h, "GET", "/api/v1/system", string(other), nil).Code)
}

func TestTopologyRoundTrip(t *testing.T) {
	h, pub := newAPI(t)
	require.Equal(t, http.StatusNotFound, do(h, "GET", "/api/v1/topology", token, nil).Code)

	tp := topology.Topology{
		Revision: 5,
		Mesh:     topology.Mesh{Subnet: "100.96.0.0/16"},
		Peers:    []topology.Peer{{ID: "node-a", PublicKey: pub, MeshIP: "100.96.0.1"}},
		Networks: []topology.Network{{ID: "mc", Subnet: "10.200.0.0/16", Slices: map[string]string{"node-a": "10.200.1.0/24"},
			Members: []topology.Member{{ServerUUID: "11111111-1111-1111-1111-111111111111", NodeID: "node-a", IP: "10.200.1.10"}}}},
	}
	w := do(h, "PUT", "/api/v1/topology", token, tp)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = do(h, "GET", "/api/v1/servers/11111111-1111-1111-1111-111111111111", token, nil)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"FEATHERPROXY_IP":"10.200.1.10"`)

	tp.Revision = 4
	require.Equal(t, http.StatusConflict, do(h, "PUT", "/api/v1/topology", token, tp).Code)

	tp.Revision = 6
	tp.Networks[0].Members[0].IP = "10.9.9.9"
	require.Equal(t, http.StatusBadRequest, do(h, "PUT", "/api/v1/topology", token, tp).Code)

	w = do(h, "GET", "/api/v1/system", token, nil)
	require.Contains(t, w.Body.String(), `"revision":5`)
	require.Contains(t, w.Body.String(), `"private_networks":true`)
}
