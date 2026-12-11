// Package router is the agent's HTTP API. FeatherPanel pushes the topology
// here and FeatherWings asks it which networks a server belongs to.
package router

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/mythicalltd/featherproxy/daemon"
	"github.com/mythicalltd/featherproxy/system"
	"github.com/mythicalltd/featherproxy/topology"
)

// Options configures the API.
type Options struct {
	Token         string
	JWTSecret     string
	MetricsPublic bool
	// DockerNetworkName maps a private network id to its Docker network.
	DockerNetworkName func(string) string
}

// New builds the gin engine.
func New(d *daemon.Daemon, opts Options) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	r.MaxMultipartMemory = 1 << 20

	r.GET("/healthz", func(c *gin.Context) {
		at, err := d.Health()
		body := gin.H{"status": "ok", "version": system.Version}
		if !at.IsZero() {
			body["last_reconcile"] = at.UTC().Format(time.RFC3339)
		}
		if err != nil {
			body["status"] = "degraded"
			body["error"] = err.Error()
			c.JSON(http.StatusServiceUnavailable, body)
			return
		}
		c.JSON(http.StatusOK, body)
	})

	metrics := gin.WrapH(promhttp.Handler())
	if opts.MetricsPublic {
		r.GET("/metrics", metrics)
	} else {
		r.GET("/metrics", requireAuth(opts), metrics)
	}

	api := r.Group("/api/v1", requireAuth(opts))
	api.GET("/system", func(c *gin.Context) {
		o := d.Options()
		rev := int64(0)
		if t := d.Topology(); t != nil {
			rev = t.Revision
		}
		mode := ""
		if d.Tunnel() != nil {
			mode = d.Tunnel().Mode()
		}
		c.JSON(http.StatusOK, gin.H{
			"version":        system.Version,
			"node_id":        o.NodeID,
			"public_key":     o.PublicKey,
			"listen_port":    o.ListenPort,
			"wireguard_mode": mode,
			"revision":       rev,
			"capabilities": gin.H{
				"private_networks": true,
				"internal_dns":     o.DNSEnabled,
				"l4_proxy":         true,
				"proxy_protocol":   true,
				"relay":            true,
			},
		})
	})

	api.GET("/topology", func(c *gin.Context) {
		t := d.Topology()
		if t == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "no topology applied yet"})
			return
		}
		c.JSON(http.StatusOK, t)
	})
	api.PUT("/topology", func(c *gin.Context) {
		var t topology.Topology
		dec := json.NewDecoder(io.LimitReader(c.Request.Body, 8<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&t); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json: " + err.Error()})
			return
		}
		err := d.Apply(c.Request.Context(), &t)
		switch {
		case errors.Is(err, daemon.ErrStale):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case err != nil && strings.HasPrefix(err.Error(), "invalid topology"):
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		case err != nil:
			// Stored, but part of the reconcile failed; it is retried.
			c.JSON(http.StatusAccepted, gin.H{"revision": t.Revision, "applied": false, "error": err.Error()})
		default:
			c.JSON(http.StatusOK, gin.H{"revision": t.Revision, "applied": true})
		}
	})

	api.GET("/peers", func(c *gin.Context) {
		if d.Tunnel() == nil {
			c.JSON(http.StatusOK, gin.H{"peers": []any{}})
			return
		}
		st, err := d.Tunnel().Status()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		ids := map[string]string{}
		if t := d.Topology(); t != nil {
			for _, p := range t.Peers {
				ids[p.PublicKey] = p.ID
			}
		}
		out := make([]gin.H, 0, len(st))
		for _, p := range st {
			out = append(out, gin.H{"id": ids[p.PublicKey], "status": p, "connected": !p.LastHandshake.IsZero() && time.Since(p.LastHandshake) < 3*time.Minute})
		}
		c.JSON(http.StatusOK, gin.H{"peers": out})
	})

	api.GET("/networks", func(c *gin.Context) {
		t := d.Topology()
		out := []gin.H{}
		if t != nil {
			for _, l := range t.LocalNetworks(d.Options().NodeID) {
				h := gin.H{"id": l.Network.ID, "name": l.Network.Name, "subnet": l.Subnet.String(), "slice": l.Slice.String(), "gateway": l.Gateway.String()}
				if opts.DockerNetworkName != nil {
					h["docker_network"] = opts.DockerNetworkName(l.Network.ID)
				}
				out = append(out, h)
			}
		}
		c.JSON(http.StatusOK, gin.H{"networks": out, "attachments": d.Attachments()})
	})

	api.GET("/servers/:uuid", func(c *gin.Context) {
		c.JSON(http.StatusOK, d.Server(c.Param("uuid"), opts.DockerNetworkName))
	})
	api.POST("/servers/:uuid/attach", func(c *gin.Context) {
		err := d.AttachServer(c.Request.Context(), c.Param("uuid"))
		info := d.Server(c.Param("uuid"), opts.DockerNetworkName)
		if err != nil {
			c.JSON(http.StatusAccepted, gin.H{"server": info, "error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"server": info})
	})
	api.DELETE("/servers/:uuid", func(c *gin.Context) {
		if err := d.DetachServer(c.Request.Context(), c.Param("uuid")); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.Status(http.StatusNoContent)
	})

	api.GET("/proxies", func(c *gin.Context) {
		if d.Proxies() == nil {
			c.JSON(http.StatusOK, gin.H{"proxies": []any{}})
			return
		}
		c.JSON(http.StatusOK, gin.H{"proxies": d.Proxies().Statuses()})
	})
	return r
}

// requireAuth accepts the static bearer token, or an HS256 JWT signed with
// the shared secret when one is configured.
func requireAuth(opts Options) gin.HandlerFunc {
	var alg *jwt.HMACSHA
	if opts.JWTSecret != "" {
		alg = jwt.NewHS256([]byte(opts.JWTSecret))
	}
	return func(c *gin.Context) {
		h := c.GetHeader("Authorization")
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || tok == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing bearer token"})
			return
		}
		if opts.Token != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(opts.Token)) == 1 {
			c.Next()
			return
		}
		if alg != nil && strings.Count(tok, ".") == 2 {
			var p jwt.Payload
			now := time.Now()
			v := jwt.ValidatePayload(&p, jwt.ExpirationTimeValidator(now), jwt.NotBeforeValidator(now))
			if _, err := jwt.Verify([]byte(tok), alg, &p, v); err == nil && p.ExpirationTime != nil {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "invalid token"})
	}
}
