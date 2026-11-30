package checkpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"mmr"
)

// Source is what a verifier reads from PostgreSQL itself.
type Source interface {
	LeafHashes(ctx context.Context, lo, hi uint64) ([]mmr.Hash, error) // mmr_leaves, error if any is missing
	PGXOR(ctx context.Context, lo, hi uint64) (mmr.Hash, error)
}

// Worker is one verifier node.
type Worker struct {
	ID          string
	Key         ed25519.PrivateKey
	Source      Source
	LogURL      string
	InternalKey string
	Every       time.Duration
	HTTP        *http.Client

	tree *mmr.MemTree // its own copy of the tree, rebuilt from PostgreSQL's leaf hashes
}

// Run polls for proposals until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	if w.Every == 0 {
		w.Every = time.Second
	}
	if w.HTTP == nil {
		w.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	t := time.NewTicker(w.Every)
	defer t.Stop()
	for {
		if err := w.Step(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("verifier", "id", w.ID, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step handles the pending proposal, if any: check it, then sign or refuse.
func (w *Worker) Step(ctx context.Context) error {
	var p *Proposal
	if err := w.call(ctx, http.MethodGet, "/internal/v2/checkpoint/pending", nil, &p); err != nil || p == nil || p.Size == 0 {
		return err
	}
	pgXOR, reason, err := w.check(ctx, p)
	if err != nil {
		return err
	}
	body := map[string]any{"size": p.Size, "verifier": w.ID}
	if reason != "" {
		body["refused"] = reason
		slog.Warn("verifier refuses checkpoint", "id", w.ID, "size", p.Size, "reason", reason)
	} else {
		body["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(w.Key, Message(p.Size, p.Root, pgXOR)))
	}
	return w.call(ctx, http.MethodPost, "/internal/v2/checkpoint/sign", body, nil)
}

// check recomputes everything from PostgreSQL; reason is non-empty to refuse.
func (w *Worker) check(ctx context.Context, p *Proposal) (pgXOR, reason string, err error) {
	if w.tree == nil || w.tree.Leaves() > p.Size {
		w.tree = mmr.NewMemTree()
	}
	if n := w.tree.Leaves(); n < p.Size {
		hs, err := w.Source.LeafHashes(ctx, n, p.Size)
		if err != nil {
			return "", "", err // projection not there yet: try again later
		}
		for _, h := range hs {
			w.tree.AppendLeaf(h)
		}
	}
	root, err := mmr.Root(w.tree, p.Size)
	if err != nil {
		return "", "", err
	}
	x, err := w.Source.PGXOR(ctx, 0, p.Size)
	if err != nil {
		return "", "", err
	}
	pgXOR = x.String()
	switch {
	case root.String() != p.Root:
		w.tree = nil // start over next time
		return pgXOR, fmt.Sprintf("root from PostgreSQL's leaves %s.. != log root %s..", root.String()[:16], p.Root[:16]), nil
	case pgXOR != p.LogXOR:
		return pgXOR, fmt.Sprintf("PostgreSQL entry_hash XOR %s.. != log XOR %s..", pgXOR[:16], p.LogXOR[:16]), nil
	}
	return pgXOR, "", nil
}

func (w *Worker) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	req, err := http.NewRequestWithContext(ctx, method, w.LogURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("X-LS-Internal-Ts", ts)
	req.Header.Set("X-LS-Internal-Sig", Sign(w.InternalKey, ts, body))
	resp, err := w.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: HTTP %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Sign is the node-to-node request signature (shared with the API package).
func Sign(key, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(ts))
	m.Write([]byte{'\n'})
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}
