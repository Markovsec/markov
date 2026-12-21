package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Markovsec/markov/internal/api"
	"github.com/Markovsec/markov/internal/audit"
	"github.com/Markovsec/markov/internal/engine"
	"github.com/Markovsec/markov/internal/privacy"
	"github.com/Markovsec/markov/internal/rules"
	"github.com/Markovsec/markov/internal/store"
	"github.com/Markovsec/markov/pkg/markov"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Dispatch CLI subcommands (e.g., `markov demo`, `markov verify`)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "demo":
			if err := runDemo(ctx, os.Args[2:], os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			return
		case "verify":
			if err := runVerify(ctx, os.Args[2:], os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			return
		case "healthcheck":
			if err := runHealthcheck(ctx, os.Args[2:], os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			return	

		case "report":
			if err := runReport(ctx, os.Args[2:], os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			return	
		}
	}

	if err := runServer(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func runServer(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("markov", flag.ContinueOnError)
	addr := fs.String("addr", envOr("MARKOV_ADDR", ":8080"), "HTTP listen address")
	modeFlag := fs.String("mode", envOr("MARKOV_MODE", "shadow"), "Engine mode: shadow or enforce")
	rulesPath := fs.String("rules", envOr("MARKOV_RULES_PATH", ""), "Path to custom YAML ruleset (defaults to embedded Nigeria Pack)")
	auditPath := fs.String("audit", envOr("MARKOV_AUDIT_PATH", ""), "Path to CBN JSONL audit log file")
	timeoutFlag := fs.Duration("timeout", 15*time.Millisecond, "Hard per-request evaluation timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	mode := markov.ModeShadow
	switch strings.ToLower(strings.TrimSpace(*modeFlag)) {
	case "shadow":
		mode = markov.ModeShadow
	case "enforce":
		mode = markov.ModeEnforce
	default:
		return fmt.Errorf("invalid mode %q (must be 'shadow' or 'enforce')", *modeFlag)
	}

	// 1. Privacy Salt (MARKOV_SALT env var; ephemeral fallback allowed only in shadow mode)
	saltStr := os.Getenv("MARKOV_SALT")
	var salt []byte
	if saltStr == "" {
		if mode == markov.ModeEnforce {
			return errors.New("MARKOV_SALT environment variable (>=32 bytes) is required in enforce mode")
		}
		salt = make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			return fmt.Errorf("generate ephemeral salt: %w", err)
		}
		logger.Warn("MARKOV_SALT not set; using ephemeral salt (shadow mode only)")
	} else {
		salt = []byte(saltStr)
	}

	hasher, err := privacy.NewHasher(salt)
	if err != nil {
		return fmt.Errorf("init privacy hasher: %w", err)
	}

	// 2. Load Ruleset
	var ruleSet *rules.CompiledRuleSet
	if strings.TrimSpace(*rulesPath) != "" {
		ruleSet, err = rules.LoadFromFile(*rulesPath)
		if err != nil {
			return fmt.Errorf("load rules %q: %w", *rulesPath, err)
		}
	} else {
		ruleSet, err = rules.LoadDefault()
		if err != nil {
			return fmt.Errorf("load default rules: %w", err)
		}
	}

	// 3. Wire Store, Pipeline, AuditSink, and Engine
	memStore := store.NewMemoryStore(store.DefaultMemoryConfig())
	pipe, err := engine.NewPipeline(engine.Config{
		Hasher:  hasher,
		Store:   memStore,
		RuleSet: ruleSet,
	})
	if err != nil {
		_ = memStore.Close()
		return fmt.Errorf("init pipeline: %w", err)
	}

	opts := []markov.Option{
		markov.WithMode(mode),
		markov.WithTimeout(*timeoutFlag),
		markov.WithStore(memStore),
		markov.WithEvaluator(pipe),
	}

	if strings.TrimSpace(*auditPath) != "" {
		sink, err := audit.NewJSONLSink(audit.DefaultJSONLConfig(*auditPath))
		if err != nil {
			_ = memStore.Close()
			return fmt.Errorf("init audit sink: %w", err)
		}
		opts = append(opts, markov.WithAuditSink(sink))
	}

	eng, err := markov.NewEngine(opts...)
	if err != nil {
		_ = memStore.Close()
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() {
		if err := eng.Close(); err != nil {
			logger.Error("engine shutdown error", "err", err)
		}
	}()

	// 4. Optional SIGHUP Zero-Downtime Rule Hot-Reload
	if strings.TrimSpace(*rulesPath) != "" {
		sighupCh := make(chan os.Signal, 1)
		signal.Notify(sighupCh, syscall.SIGHUP)
		go func() {
			defer signal.Stop(sighupCh)
			for {
				select {
				case <-ctx.Done():
					return
				case <-sighupCh:
					fresh, err := rules.LoadFromFile(*rulesPath)
					if err != nil {
						logger.Error("SIGHUP rule reload failed; keeping active ruleset", "err", err)
						continue
					}
					if err := pipe.ReloadRules(fresh); err != nil {
						logger.Error("SIGHUP rule swap failed", "err", err)
						continue
					}
					logger.Info("SIGHUP rule reload succeeded", "version", fresh.Version, "rules", fresh.RuleCount())
				}
			}
		}()
	}

	// 5. Hardened HTTP Sidecar Server
	apiSrv, err := api.NewServer(api.ServerConfig{
		Engine:     eng,
		RuleMetaFn: pipe.RuleSetMeta,
		APIKey:     os.Getenv("MARKOV_API_KEY"),
		Logger:     logger,
	})
	if err != nil {
		return fmt.Errorf("init api server: %w", err)
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		ver, _ := pipe.RuleSetMeta()
		logger.Info("markov sidecar listening",
			"addr", *addr,
			"mode", mode,
			"rule_version", ver,
			"auth_enabled", os.Getenv("MARKOV_API_KEY") != "",
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}