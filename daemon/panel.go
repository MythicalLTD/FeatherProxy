package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apex/log"

	"github.com/mythicalltd/featherproxy/topology"
)

// PanelTopologyPath is the FeatherPanel endpoint the agent pulls from.
const PanelTopologyPath = "/api/remote/featherproxy/topology"

// PollPanel pulls the topology from FeatherPanel every interval, so a node
// that missed a push (restart, network blip) catches up on its own. The
// panel answers 304 when the agent already has the latest revision.
func (d *Daemon) PollPanel(ctx context.Context, base, token string, every time.Duration) {
	u, err := url.Parse(strings.TrimRight(base, "/") + PanelTopologyPath)
	if err != nil {
		log.WithField("error", err).Error("invalid panel url, not polling")
		return
	}
	client := &http.Client{Timeout: 15 * time.Second}
	for {
		if err := d.pullOnce(ctx, client, u, token); err != nil && ctx.Err() == nil {
			log.WithField("error", err).Warn("could not pull topology from panel")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (d *Daemon) pullOnce(ctx context.Context, client *http.Client, u *url.URL, token string) error {
	q := u.Query()
	q.Set("node", d.opts.NodeID)
	if t := d.Topology(); t != nil {
		q.Set("revision", fmt.Sprint(t.Revision))
	}
	uu := *u
	uu.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uu.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-FeatherProxy-Public-Key", d.opts.PublicKey)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified, http.StatusNoContent:
		return nil
	case http.StatusOK:
	default:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("panel answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	// FeatherPanel wraps payloads as {"success":true,"data":{...}}; accept
	// both that and a bare topology.
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	raw := body
	if json.Unmarshal(body, &envelope) == nil && len(envelope.Data) > 0 {
		raw = envelope.Data
	}
	var t topology.Topology
	if err := json.Unmarshal(raw, &t); err != nil {
		return fmt.Errorf("decode topology: %w", err)
	}
	if cur := d.Topology(); cur != nil && cur.Revision == t.Revision {
		return nil
	}
	if err := d.Apply(ctx, &t); err != nil && !errors.Is(err, ErrStale) {
		return err
	}
	return nil
}
