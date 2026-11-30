// Package client is a signing HTTP client for LogSentinel. It is used by the
// simulated agents (cmd/agent) and by the Forensics Lab, which attacks the
// server through its real public HTTP interface.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"sigauth"
)

type Client struct {
	BaseURL string
	KeyID   string
	Secret  string
	HTTP    *http.Client
	Now     func() time.Time
	// Agent, when set, signs with the v2 forward-secure Ed25519 ratchet instead
	// of HMAC, and Ingest posts to /v2/logs/ingest.
	Agent *sigauth.Agent
}

func New(baseURL, keyID, secret string) *Client {
	return &Client{BaseURL: baseURL, KeyID: keyID, Secret: secret, HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}
}

// Response is a completed exchange.
type Response struct {
	Status   int
	Header   http.Header
	Body     []byte
	Duration time.Duration
}

// Prepare builds and signs a request. Callers may mutate it afterwards to
// simulate attacks (the signature will then no longer match).
func (c *Client) Prepare(ctx context.Context, method, path, idemKey string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if idemKey != "" {
		req.Header.Set(sigauth.HeaderIdempotency, idemKey)
	}
	if c.Agent != nil {
		if err := c.Agent.Sign(req, body, countEvents(body)); err != nil {
			return nil, err
		}
		return req, nil
	}
	sigauth.SignRequest(req, c.KeyID, c.Secret, body, c.Now())
	return req, nil
}

// Send transmits req with body (body is re-attached so a request can be resent verbatim).
func (c *Client) Send(req *http.Request, body []byte) (*Response, error) {
	r := req.Clone(req.Context())
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	start := time.Now()
	resp, err := c.HTTP.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if c.Agent != nil {
		if k, perr := strconv.ParseUint(resp.Header.Get(sigauth.HeaderKnownEpoch), 10, 64); perr == nil {
			c.Agent.Acknowledge(k) // the server has stored our announcements up to epoch k
		}
		// The server refuses a key past its 60 s / 100,000-event budget (found by
		// the simulation: an agent that corrected a fast clock backwards rotates
		// late). Rotate before the next request.
		if resp.StatusCode == http.StatusUnauthorized && (bytes.Contains(b, []byte(sigauth.CodeEpochExpired)) || bytes.Contains(b, []byte(sigauth.CodeEpochExhausted))) {
			_ = c.Agent.Rotate()
		}
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: b, Duration: time.Since(start)}, err
}

// Do signs and sends.
func (c *Client) Do(ctx context.Context, method, path, idemKey string, body []byte) (*Response, error) {
	req, err := c.Prepare(ctx, method, path, idemKey, body)
	if err != nil {
		return nil, err
	}
	return c.Send(req, body)
}

// Ingest posts a batch.
func (c *Client) Ingest(ctx context.Context, idemKey string, body []byte) (*Response, error) {
	path := "/v1/logs/ingest"
	if c.Agent != nil {
		path = "/v2/logs/ingest"
	}
	return c.Do(ctx, http.MethodPost, path, idemKey, body)
}

// countEvents is the batch size a v2 key is charged for (0 if not a batch).
func countEvents(body []byte) int {
	var b struct {
		Events []json.RawMessage `json:"events"`
	}
	_ = json.Unmarshal(body, &b)
	return len(b.Events)
}
