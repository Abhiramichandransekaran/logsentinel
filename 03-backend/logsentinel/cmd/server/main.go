// Command server runs the LogSentinel API (and serves the built frontend).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"logsentinel/internal/api"
	"logsentinel/internal/checkpoint"
	"logsentinel/internal/replay"
	"logsentinel/internal/store"
	"segstore"
	"sigauth"
)

const version = "1.0.0"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	// Hosting platforms (Render, Railway, Fly) announce the port in $PORT.
	addr := env("LS_ADDR", ":"+env("PORT", "8080"))
	dbURL := env("DATABASE_URL", "postgres://logsentinel:logsentinel@localhost:5433/logsentinel?sslmode=disable")
	dataDir := env("LS_DATA_DIR", "./data")
	keysFile := env("LS_KEYS_FILE", "./config/keys.dev.json")
	webDir := env("LS_WEB_DIR", "../../02-frontend/dist")
	skew, err := time.ParseDuration(env("LS_SKEW", "5m"))
	if err != nil {
		return fmt.Errorf("LS_SKEW: %w", err)
	}
	if st, err := os.Stat(webDir); err != nil || !st.IsDir() {
		slog.Warn("frontend build not found; serving API only", "LS_WEB_DIR", webDir)
		webDir = ""
	}
	_, port, _ := net.SplitHostPort(addr)
	selfURL := env("LS_SELF_URL", "http://127.0.0.1:"+port)

	// Production: secrets come from the LS_KEYS_JSON environment variable and
	// never from the repository. Development: config/keys.dev.json.
	var rawKeys []byte
	if raw := os.Getenv("LS_KEYS_JSON"); raw != "" {
		rawKeys, keysFile = []byte(raw), "$LS_KEYS_JSON"
	} else if rawKeys, err = os.ReadFile(keysFile); err != nil {
		return fmt.Errorf("load keys: %w", err)
	}
	keys, err := sigauth.ParseKeyring(rawKeys)
	if err != nil {
		return fmt.Errorf("load keys %s: %w", keysFile, err)
	}
	// v2: forward-secure Ed25519 agents (epoch-0 public keys only, no secrets).
	agents, err := sigauth.ParseAgents(rawKeys)
	if err != nil {
		return fmt.Errorf("load agents %s: %w", keysFile, err)
	}
	if strings.Contains(keysFile, ".dev.") {
		slog.Warn("using DEVELOPMENT credentials", "file", keysFile)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// v2 Module II: LS_ROLE=all (default) is the log node and serves everything;
	// LS_ROLE=api is a stateless ingest node that forwards to LS_LOG_NODE_URL.
	role := env("LS_ROLE", "all")
	host, _ := os.Hostname()
	nodeName := env("LS_NODE_NAME", host)
	var st *store.Store
	switch role {
	case "all":
		st, err = store.Open(ctx, dbURL, dataDir, segstore.Options{MaxSegmentRecords: 1000, IndexInterval: 32})
	case "api":
		if os.Getenv("LS_LOG_NODE_URL") == "" || os.Getenv("LS_INTERNAL_KEY") == "" {
			return errors.New("LS_ROLE=api needs LS_LOG_NODE_URL and LS_INTERNAL_KEY")
		}
		st, err = store.OpenPool(ctx, dbURL)
	case "verifier":
		return runVerifier(ctx, dbURL, addr)
	default:
		return fmt.Errorf("LS_ROLE must be all or api, not %q", role)
	}
	if err != nil {
		return err
	}
	defer st.Close()

	demoUsers := env("LS_DEMO_USERS", "true") == "true" && role == "all"
	if demoUsers {
		if err := st.SeedDemoUsers(ctx); err != nil {
			return fmt.Errorf("seed demo users: %w", err)
		}
		slog.Warn("demo accounts enabled (LS_DEMO_USERS=true): disable in production")
	}

	verifiers, err := checkpoint.ParseVerifiers(rawKeys)
	if err != nil {
		return fmt.Errorf("load verifiers %s: %w", keysFile, err)
	}
	srv := api.New(st, sigauth.NewVerifier(keys, skew), api.Config{
		LabEnabled:     env("LS_LAB_ENABLED", "true") == "true",
		SelfURL:        selfURL,
		LabIngestKey:   env("LS_LAB_INGEST_KEY", "agent-ingest"),
		LabReadOnlyKey: env("LS_LAB_READONLY_KEY", "analyst"),
		WebDir:         webDir,
		Version:        version,
		CookieSecure:   env("LS_COOKIE_SECURE", "false") == "true",
		// On Render (which sets RENDER=true) traffic always arrives via its Cloudflare edge.
		TrustProxy: env("LS_TRUST_PROXY", map[bool]string{true: "true", false: "false"}[os.Getenv("RENDER") == "true"]) == "true",
		DemoUsers:  demoUsers,
		NodeName:    nodeName,
		LogNodeURL:  os.Getenv("LS_LOG_NODE_URL"),
		InternalKey: os.Getenv("LS_INTERNAL_KEY"),
	})
	srv.Verifiers = verifiers
	if role == "all" {
		srv.EnableDetections() // v2 Module III: streaming engine fed by the projector
	}
	slog.Info("node role", "role", role, "node", nodeName, "checkpoint_verifiers", len(verifiers))
	// The replay gate keeps agent nonces for the spec's 120 s window: in Valkey,
	// shared by every API node, or in process when LS_VALKEY_ADDR is unset (one
	// instance only, e.g. the Render free plan).
	var gate sigauth.ReplayGate = sigauth.NewMemReplay(120*time.Second, 1_000_000)
	if addr := os.Getenv("LS_VALKEY_ADDR"); addr != "" {
		vg, err := replay.NewGate(ctx, addr)
		if err != nil {
			return err
		}
		defer vg.Close()
		gate = vg
		slog.Info("replay gate: Valkey", "addr", addr)
	} else {
		slog.Warn("replay gate: in-process (LS_VALKEY_ADDR unset); correct for a single instance only")
	}
	srv.Ed, err = sigauth.NewEdVerifier(ctx, agents, st.AgentEpochs(), gate, srv.Clock.Physical)
	if err != nil {
		return err
	}
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 3 * time.Minute, IdleTimeout: 2 * time.Minute}

	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	slog.Info("LogSentinel listening", "addr", addr, "ui", webDir != "", "lab", srv.Cfg.LabEnabled, "keys", keys.IDs(), "agents", srv.Ed.AgentIDs(),"data", dataDir)

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		slog.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}
	return nil
}
