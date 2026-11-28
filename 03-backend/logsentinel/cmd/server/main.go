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
	var keys *sigauth.Keyring
	if raw := os.Getenv("LS_KEYS_JSON"); raw != "" {
		keys, err = sigauth.ParseKeyring([]byte(raw))
		keysFile = "$LS_KEYS_JSON"
	} else {
		keys, err = sigauth.LoadKeyring(keysFile)
	}
	if err != nil {
		return fmt.Errorf("load keys: %w", err)
	}
	if strings.Contains(keysFile, ".dev.") {
		slog.Warn("using DEVELOPMENT credentials", "file", keysFile)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, dbURL, dataDir, segstore.Options{MaxSegmentRecords: 1000, IndexInterval: 32})
	if err != nil {
		return err
	}
	defer st.Close()

	demoUsers := env("LS_DEMO_USERS", "true") == "true"
	if demoUsers {
		if err := st.SeedDemoUsers(ctx); err != nil {
			return fmt.Errorf("seed demo users: %w", err)
		}
		slog.Warn("demo accounts enabled (LS_DEMO_USERS=true): disable in production")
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
	})
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 3 * time.Minute, IdleTimeout: 2 * time.Minute}

	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	slog.Info("LogSentinel listening", "addr", addr, "ui", webDir != "", "lab", srv.Cfg.LabEnabled, "keys", keys.IDs(), "data", dataDir)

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
