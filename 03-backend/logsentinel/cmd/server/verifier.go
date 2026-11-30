package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"logsentinel/internal/checkpoint"
	"logsentinel/internal/store"
)

// runVerifier is LS_ROLE=verifier (v2 Module II milestone 4): one checkpoint
// verifier node. It reads PostgreSQL itself, rebuilds the MMR root from the
// leaf hashes there, compares the cross-store XOR, and signs the log node's
// proposal only if both match. It serves /healthz only.
func runVerifier(ctx context.Context, dbURL, addr string) error {
	id, seedHex := os.Getenv("LS_VERIFIER_ID"), os.Getenv("LS_VERIFIER_SEED")
	seed, err := hex.DecodeString(seedHex)
	if id == "" || err != nil || len(seed) != ed25519.SeedSize || os.Getenv("LS_LOG_NODE_URL") == "" || os.Getenv("LS_INTERNAL_KEY") == "" {
		return errors.New("LS_ROLE=verifier needs LS_VERIFIER_ID, LS_VERIFIER_SEED (32 bytes hex), LS_LOG_NODE_URL and LS_INTERNAL_KEY")
	}
	st, err := store.OpenPool(ctx, dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	w := &checkpoint.Worker{ID: id, Key: ed25519.NewKeyFromSeed(seed), Source: st,
		LogURL: os.Getenv("LS_LOG_NODE_URL"), InternalKey: os.Getenv("LS_INTERNAL_KEY"), Every: time.Second}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	hs := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = hs.ListenAndServe() }()
	slog.Info("checkpoint verifier running", "id", id, "log_node", w.LogURL)
	w.Run(ctx)
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}
