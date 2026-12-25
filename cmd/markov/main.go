package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Markovsec/markov/pkg/audit"
	"github.com/Markovsec/markov/pkg/proxy"
	"github.com/Markovsec/markov/pkg/routes"
	"github.com/Markovsec/markov/pkg/state"
)

const (
	minAPIKeyLen           = 16
	defaultListenAddr      = ":8080"
	defaultShutdownTimeout = 10 * time.Second
	defaultRuleVersion     = "v0.2.0"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "report":
			if err := runReport(context.Background(), os.Args[2:], os.Stdout); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					os.Exit(0)
				}
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			return
		case "healthcheck":
			if err := runHealthcheck(context.Background(), os.Args[2:], os.Stdout); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					os.Exit(0)
				}
				fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "serve":
			// Fall through to start the HTTP sidecar server.
		case "version", "-v", "--version":
			fmt.Printf("markov %s\n", defaultRuleVersion)
			return
		case "help", "-h", "--help":
			printUsage(os.Stdout)
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
			printUsage(os.Stderr)
			os.Exit(2)
		}
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	if err := run(logger); err != nil {
		logger.Error("markov exited with error", "error", err)
		os.Exit(1)
	}
}

func printUsage(w *os.File) {
	fmt.Fprint(w, `Usage:
  markov [serve]                   Start the Markov risk sidecar HTTP server
  markov healthcheck [flags]       Probe a running Markov HTTP endpoint (for Docker/K8s)
  markov report [flags]            Verify a JSONL audit log and generate an HTML report
  markov version                   Print the Markov version
  markov help                      Show this help message

Run "markov report -h" for report flags.
`)
}

func run(logger *slog.Logger) error {
	cfgPath := strings.TrimSpace(os.Getenv("MARKOV_CONFIG_PATH"))
	if cfgPath == "" {
		cfgPath = "./configs/markov.yaml"
	}

	apiKey := strings.TrimSpace(os.Getenv("MARKOV_API_KEY"))
	if len(apiKey) < minAPIKeyLen {
		return fmt.Errorf("MARKOV_API_KEY must be set and at least %d characters", minAPIKeyLen)
	}

	addr := strings.TrimSpace(os.Getenv("MARKOV_ADDR"))
	if addr == "" {
		addr = defaultListenAddr
	}

	// 1. Load and strictly validate routes at startup (fail fast before binding port).
	routeReg, err := routes.LoadFromFile(cfgPath)
	if err != nil {
		logRouteValidationError(logger, "startup routes config invalid", cfgPath, err)
		return fmt.Errorf("load routes: %w", err)
	}
	_, initialETag := routeReg.ManifestBytes()
	logger.Info("routes registry loaded",
		"config_path", cfgPath,
		"mode", routeReg.Mode(),
		"route_count", routeReg.RouteCount(),
		"manifest_etag", initialETag,
	)

	// 2. Root context cancels cleanly on SIGINT / SIGTERM.
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var shuttingDown atomic.Bool

	// 3. Initialize stateful backends (Memory/Redis + JSONL/Postgres).
	stateStore, err := initStateStore(ctx, logger)
	if err != nil {
		return err
	}
	auditSink, closePGPool, err := initAuditSink(ctx, logger)
	if err != nil {
		_ = stateStore.Close()
		return err
	}

	// 4. Start single-threaded SIGHUP reloader (safe on Linux/Docker; compiles cleanly on Windows).
	startReloadLoop(ctx, logger, cfgPath, routeReg)

	// 5. Configure manifest caching via env if overridden (e.g. "0" during local dev).
	var manifestOpts []routes.HandlerOption
	if rawMaxAge := strings.TrimSpace(os.Getenv("MARKOV_MANIFEST_CACHE_SECONDS")); rawMaxAge != "" {
		secs, parseErr := strconv.Atoi(rawMaxAge)
		if parseErr != nil || secs < 0 {
			cleanupBackends(logger, auditSink, closePGPool, stateStore)
			return fmt.Errorf("invalid MARKOV_MANIFEST_CACHE_SECONDS %q", rawMaxAge)
		}
		manifestOpts = append(manifestOpts, routes.WithCacheMaxAge(time.Duration(secs)*time.Second))
	}

	// 6. Wire evaluator (shared by POST /v1/evaluate and reverse proxy mode).
	riskEvaluator := newEvaluator(routeReg, stateStore, auditSink, logger)

	// 7. Wire HTTP routes.
	auth := newAPIKeyMiddleware(apiKey, logger)
	mux := http.NewServeMux()

	// Register without a method prefix so unauthenticated POSTs return 401
	// and authenticated wrong-method calls receive ManifestHandler's JSON 405.
	mux.Handle("/v1/routes/manifest", auth(routeReg.ManifestHandler(manifestOpts...)))
	mux.Handle("/v1/evaluate", auth(evaluateHandler(riskEvaluator)))

	var proxyHandler *proxy.Handler
	if rawUpstream := strings.TrimSpace(os.Getenv("UPSTREAM_URL")); rawUpstream != "" {
		evalTimeout, envErr := envDurationMs("MARKOV_EVAL_TIMEOUT_MS", proxy.DefaultEvalTimeout)
		if envErr != nil {
			cleanupBackends(logger, auditSink, closePGPool, stateStore)
			return envErr
		}

		preserveHost := strings.EqualFold(strings.TrimSpace(os.Getenv("MARKOV_PROXY_PRESERVE_HOST")), "true")
		flushInterval := time.Duration(0)
		if strings.EqualFold(strings.TrimSpace(os.Getenv("MARKOV_PROXY_STREAMING")), "true") {
			flushInterval = -1 // Immediate flush for SSE / chunked responses
		}

		p, proxyErr := proxy.New(proxy.Config{
			UpstreamURL:   rawUpstream,
			Routes:        routeReg,
			Evaluator:     riskEvaluator,
			EvalTimeout:   evalTimeout,
			PreserveHost:  preserveHost,
			FlushInterval: flushInterval,
			Logger:        logger,
		})
		if proxyErr != nil {
			cleanupBackends(logger, auditSink, closePGPool, stateStore)
			return fmt.Errorf("init reverse proxy: %w", proxyErr)
		}

		proxyHandler = p
		mux.Handle("/", p)

		logger.Info("zero-code reverse proxy enabled",
			"upstream_url", redactURL(rawUpstream),
			"eval_timeout_ms", evalTimeout.Milliseconds(),
			"preserve_host", preserveHost,
		)
	}

	// Health & readiness probes (unauthenticated for ALB/ECS/App Runner checks).
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONBytes(w, http.StatusOK, []byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", readyzHandler(&shuttingDown, stateStore, auditSink, proxyHandler))

	readTimeout := 5 * time.Second
	writeTimeout := 5 * time.Second
	if proxyHandler != nil {
		readTimeout = 30 * time.Second
		writeTimeout = 60 * time.Second // Allows slow bank/KYC upstream calls without severing
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           recoverMiddleware(logger, mux),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("markov server listening", "addr", addr)
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	var runErr error
	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			runErr = fmt.Errorf("http server failed: %w", serveErr)
		}
	case <-ctx.Done():
		shuttingDown.Store(true)
		logger.Info("shutdown signal received; draining in-flight requests")

		shutdownCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			runErr = fmt.Errorf("graceful shutdown failed: %w", err)
		}
	}

	// Ordered teardown: flush audit sink -> close pgxpool -> close state store.
	cleanupBackends(logger, auditSink, closePGPool, stateStore)

	if runErr == nil {
		logger.Info("markov server stopped cleanly")
	}
	return runErr
}

// newEvaluator wires Markov's in-process scoring & audit pipeline.
// Replace or expand the scoring block here as you add custom rule-pack evaluators.
func newEvaluator(
	routeReg *routes.Registry,
	stateStore state.Store,
	auditSink audit.Sink,
	logger *slog.Logger,
) proxy.Evaluator {
	return proxy.EvaluatorFunc(func(ctx context.Context, req *routes.EvaluateRequest) (proxy.Decision, error) {
		start := time.Now()

		// Track per-route + actor sliding-window velocity in StateStore (1 minute window).
		actorKey := req.AccountID
		if actorKey == "" {
			actorKey = req.IPSubnet
		}
		if actorKey == "" {
			actorKey = "anon"
		}

		score := 0
		var reasons []string
		if count, err := stateStore.IncrWindow(ctx, "vel:"+req.RouteID+":"+actorKey, time.Minute); err == nil && count > 20 {
			score += 80
			reasons = append(reasons, "velocity_exceeded")
		}

		action := "ALLOW"
		if score >= 80 {
			action = "BLOCK"
		} else if score >= 50 {
			action = "STEP_UP"
		}

		mode := string(routeReg.Mode())
		effectiveAction := action
		if mode == string(routes.ModeShadow) {
			effectiveAction = "ALLOW"
		}

		latencyMs := float64(time.Since(start).Microseconds()) / 1000.0
		dec := proxy.Decision{
			Action:          action,
			EffectiveAction: effectiveAction,
			Score:           score,
			RuleVersion:     defaultRuleVersion,
			Reasons:         reasons,
		}

		// Record PII-free hash-chained audit entry.
		if err := auditSink.Write(ctx, audit.DecisionRecord{
			RuleVersion:     dec.RuleVersion,
			Mode:            mode,
			RequestID:       req.RequestID,
			RouteID:         req.RouteID,
			Score:           dec.Score,
			Action:          dec.Action,
			EffectiveAction: dec.EffectiveAction,
			EstCostMinor:    req.EstCostMinor,
			Currency:        req.Currency,
			LatencyMs:       latencyMs,
			Reasons:         dec.Reasons,
		}); err != nil {
			logger.Warn("audit write failed", "request_id", req.RequestID, "error", err.Error())
		}

		return dec, nil
	})
}

func evaluateHandler(eval proxy.Evaluator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONBytes(w, http.StatusMethodNotAllowed, []byte(`{"error":"method not allowed","code":"method_not_allowed"}`))
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, routes.DefaultMaxBodyBytes)
		var req routes.EvaluateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONBytes(w, http.StatusBadRequest, []byte(`{"error":"invalid json payload","code":"bad_request"}`))
			return
		}
		if strings.TrimSpace(req.RequestID) == "" {
			req.RequestID = strings.TrimSpace(r.Header.Get("X-Request-Id"))
		}
		if req.RequestID == "" {
			req.RequestID = fmt.Sprintf("req_%d", time.Now().UnixNano())
		}

		dec, err := eval.Evaluate(r.Context(), &req)
		if err != nil {
			writeJSONBytes(w, http.StatusInternalServerError, []byte(`{"error":"evaluation failed","code":"evaluation_error"}`))
			return
		}

		payload, _ := json.Marshal(dec)
		writeJSONBytes(w, http.StatusOK, payload)
	}
}

func initStateStore(ctx context.Context, logger *slog.Logger) (state.Store, error) {
	redisURL := strings.TrimSpace(os.Getenv("REDIS_URL"))
	if redisURL == "" {
		logger.Info("state store initialized", "backend", "memory")
		return state.NewMemoryStore(30 * time.Second), nil
	}

	timeout, err := envDurationMs("MARKOV_REDIS_TIMEOUT_MS", state.DefaultRedisTimeout)
	if err != nil {
		return nil, err
	}

	failOpen := !strings.EqualFold(strings.TrimSpace(os.Getenv("MARKOV_REDIS_FAIL_OPEN")), "false")
	store, err := state.NewRedisStore(state.RedisConfig{
		URL:       redisURL,
		KeyPrefix: strings.TrimSpace(os.Getenv("MARKOV_REDIS_PREFIX")),
		Timeout:   timeout,
		FailOpen:  failOpen,
		Logger:    logger,
	})
	if err != nil {
		return nil, fmt.Errorf("init redis state store: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := store.Ping(pingCtx); err != nil {
		if !failOpen {
			_ = store.Close()
			return nil, fmt.Errorf("redis startup ping failed (fail_open=false): %w", err)
		}
		logger.Warn("redis startup ping failed; continuing in fail-open mode",
			"redis_url", redactURL(redisURL),
			"error", err.Error(),
		)
	} else {
		logger.Info("state store initialized",
			"backend", "redis",
			"redis_url", redactURL(redisURL),
			"timeout_ms", timeout.Milliseconds(),
			"fail_open", failOpen,
		)
	}

	return store, nil
}

func initAuditSink(ctx context.Context, logger *slog.Logger) (audit.Sink, func(), error) {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		path := strings.TrimSpace(os.Getenv("MARKOV_AUDIT_PATH"))
		if path == "" {
			path = "./var/audit/markov.jsonl"
		}
		syncOnWrite := strings.EqualFold(strings.TrimSpace(os.Getenv("MARKOV_AUDIT_SYNC")), "true")

		sink, err := audit.NewJSONLSinkWithConfig(audit.JSONLConfig{
			Path:        path,
			SyncOnWrite: syncOnWrite,
		})
		if err != nil {
			return nil, func() {}, fmt.Errorf("init jsonl audit sink: %w", err)
		}
		logger.Info("audit sink initialized", "backend", "jsonl", "path", path, "sync_on_write", syncOnWrite)
		return sink, func() {}, nil
	}

	poolCfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		return nil, func() {}, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	poolCfg.MaxConns = 16
	poolCfg.MinConns = 2
	poolCfg.MaxConnIdleTime = 5 * time.Minute

	initCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	pool, err := pgxpool.NewWithConfig(initCtx, poolCfg)
	if err != nil {
		return nil, func() {}, fmt.Errorf("connect postgres pool: %w", err)
	}
	if err := pool.Ping(initCtx); err != nil {
		pool.Close()
		return nil, func() {}, fmt.Errorf("postgres startup ping failed: %w", err)
	}

	sink, err := audit.NewPostgresSink(initCtx, audit.PostgresConfig{
		Pool:   pool,
		Logger: logger,
	})
	if err != nil {
		pool.Close()
		return nil, func() {}, fmt.Errorf("init postgres audit sink: %w", err)
	}

	logger.Info("audit sink initialized", "backend", "postgres", "database_url", redactURL(dbURL))
	return sink, pool.Close, nil
}

func cleanupBackends(logger *slog.Logger, auditSink audit.Sink, closePGPool func(), stateStore state.Store) {
	if auditSink != nil {
		if err := auditSink.Close(); err != nil {
			logger.Error("audit sink close failed", "error", err.Error())
		}
	}
	if closePGPool != nil {
		closePGPool()
	}
	if stateStore != nil {
		if err := stateStore.Close(); err != nil {
			logger.Error("state store close failed", "error", err.Error())
		}
	}
}

func readyzHandler(
	shuttingDown *atomic.Bool,
	stateStore state.Store,
	auditSink audit.Sink,
	proxyHandler *proxy.Handler,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if shuttingDown.Load() {
			writeJSONBytes(w, http.StatusServiceUnavailable, []byte(`{"ready":false,"status":"shutting_down"}`))
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		defer cancel()

		checks := map[string]string{
			"state": "ok",
			"audit": "ok",
		}
		ready := true

		if err := stateStore.Ping(ctx); err != nil {
			checks["state"] = "error: " + err.Error()
			ready = false
		}
		if err := auditSink.Ping(ctx); err != nil {
			checks["audit"] = "error: " + err.Error()
			ready = false
		}

		resp := map[string]any{
			"ready":  ready,
			"checks": checks,
			"state":  stateStore.Stats(),
			"audit":  auditSink.Stats(),
		}
		if proxyHandler != nil {
			resp["proxy"] = proxyHandler.Stats()
		}

		status := http.StatusOK
		if !ready {
			status = http.StatusServiceUnavailable
		}
		payload, _ := json.Marshal(resp)
		writeJSONBytes(w, status, payload)
	}
}

// startReloadLoop listens for SIGHUP and atomically swaps the compiled route table.
func startReloadLoop(ctx context.Context, logger *slog.Logger, cfgPath string, routeReg *routes.Registry) {
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)

	go func() {
		defer signal.Stop(sighupCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighupCh:
				start := time.Now()
				_, prevETag := routeReg.ManifestBytes()

				if err := routeReg.ReloadFromFile(cfgPath); err != nil {
					logRouteValidationError(logger, "routes reload rejected; keeping previous snapshot", cfgPath, err)
					continue
				}

				_, newETag := routeReg.ManifestBytes()
				logger.Info("routes registry reloaded",
					"config_path", cfgPath,
					"mode", routeReg.Mode(),
					"route_count", routeReg.RouteCount(),
					"prev_etag", prevETag,
					"etag", newETag,
					"changed", prevETag != newETag,
					"duration_ms", time.Since(start).Milliseconds(),
				)
			}
		}
	}()
}

// newAPIKeyMiddleware validates X-Markov-Key or Authorization: Bearer tokens
// using constant-time SHA-256 comparison so key length is never leaked via timing.
func newAPIKeyMiddleware(expectedKey string, logger *slog.Logger) func(http.Handler) http.Handler {
	expectedDigest := sha256.Sum256([]byte(expectedKey))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			provided := extractAPIKey(r)
			if provided == "" {
				writeUnauthorized(w)
				return
			}

			providedDigest := sha256.Sum256([]byte(provided))
			if subtle.ConstantTimeCompare(providedDigest[:], expectedDigest[:]) != 1 {
				logger.Warn("rejected invalid api key", "path", r.URL.Path, "method", r.Method)
				writeUnauthorized(w)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func extractAPIKey(r *http.Request) string {
	if key := strings.TrimSpace(r.Header.Get("X-Markov-Key")); key != "" {
		return key
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func envDurationMs(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return 0, fmt.Errorf("invalid %s=%q: must be a positive integer (ms)", key, raw)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

func redactURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Redacted()
	}
	return "<invalid-url>"
}

func writeJSONBytes(w http.ResponseWriter, status int, payload []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="markov"`)
	writeJSONBytes(w, http.StatusUnauthorized, []byte(`{"error":"unauthorized","code":"unauthorized"}`))
}

func recoverMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("http handler panic recovered",
					"panic", fmt.Sprint(rec),
					"method", r.Method,
					"path", r.URL.Path,
				)
				writeJSONBytes(w, http.StatusInternalServerError, []byte(`{"error":"internal server error","code":"internal_error"}`))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func logRouteValidationError(logger *slog.Logger, msg, cfgPath string, err error) {
	var vErr *routes.ValidationError
	if errors.As(err, &vErr) {
		logger.Error(msg,
			"config_path", cfgPath,
			"route_index", vErr.RouteIndex,
			"match", vErr.Match,
			"field", vErr.Field,
			"reason", vErr.Reason,
			"error", err.Error(),
		)
		return
	}
	logger.Error(msg, "config_path", cfgPath, "error", err.Error())
}
