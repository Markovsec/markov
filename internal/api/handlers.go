package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Markovsec/markov/pkg/markov"
)

const (
	defaultMaxBodyBytes  = 1 << 20 // 1 MiB
	defaultReadyTimeout  = 2 * time.Second
)

// ServerConfig configures the Markov HTTP API server.
type ServerConfig struct {
	Engine       *markov.Engine
	RuleMetaFn   func() (version, checksum string) // Optional; reports active ruleset metadata
	APIKey       string                            // Optional; enables Bearer auth on /v1/* routes
	MaxBodyBytes int64                             // Optional; defaults to 1 MiB
	Logger       *slog.Logger                      // Optional
}

// Server exposes Markov's HTTP sidecar endpoints.
type Server struct {
	eng          *markov.Engine
	ruleMetaFn   func() (string, string)
	apiKey       string
	maxBodyBytes int64
	logger       *slog.Logger
}

// NewServer creates a validated HTTP API server.

// It does not start listening; call Handler() to get the HTTP handler.
// If cfg.Engine is nil, it returns an error.
// If cfg.MaxBodyBytes is <= 0, it defaults to 1 MiB.
// If cfg.Logger is nil, it defaults to slog.Default().
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Engine == nil {
		return nil, errors.New("api: engine is required")
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	return &Server{
		eng:          cfg.Engine,
		ruleMetaFn:   cfg.RuleMetaFn,
		apiKey:       strings.TrimSpace(cfg.APIKey),
		maxBodyBytes: maxBody,
		logger:       cfg.Logger,
	}, nil
}

// Handler builds the production HTTP router and middleware chain.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Probes stay unauthenticated for Docker/Kubernetes liveness & readiness checks.
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)

	// Protected evaluation endpoint.
	evalHandler := BearerAuthMiddleware(s.apiKey)(
		MaxBodyMiddleware(s.maxBodyBytes)(
			http.HandlerFunc(s.handleEvaluate),
		),
	)
	mux.Handle("POST /v1/evaluate", evalHandler)

	var h http.Handler = mux
	h = AccessLogMiddleware(s.logger)(h)
	h = RecoverMiddleware(s.logger)(h)
	h = RequestIDMiddleware(h)
	return h
}

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req markov.Request
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid_json", "malformed or unknown field in JSON payload")
		return
	}

	// Reject trailing garbage or second JSON objects.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", "request body must contain a single JSON object")
		return
	}

	if strings.TrimSpace(req.RequestID) == "" {
		req.RequestID = RequestIDFromContext(r.Context())
	}
	if req.Method == "" {
		req.Method = r.Method
	}

	if err := req.Validate(); err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	decision := s.eng.Evaluate(r.Context(), &req)
	writeJSON(w, http.StatusOK, decision)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	resp := map[string]any{
		"status": "ok",
		"mode":   s.eng.Config().Mode,
	}
	if s.ruleMetaFn != nil {
		ver, sum := s.ruleMetaFn()
		resp["rule_version"] = ver
		if len(sum) > 12 {
			sum = sum[:12]
		}
		resp["rule_checksum"] = sum
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), defaultReadyTimeout)
	defer cancel()

	if err := s.eng.Ping(ctx); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "not_ready", "backing dependencies unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ready",
		"dropped_audits": s.eng.DroppedAudits(),
	})
}