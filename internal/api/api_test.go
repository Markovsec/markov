package api

import (
	
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Markovsec/markov/internal/engine"
	"github.com/Markovsec/markov/internal/privacy"
	"github.com/Markovsec/markov/internal/store"
	"github.com/Markovsec/markov/pkg/markov"
)

func newTestServer(t *testing.T, apiKey string, maxBody int64) (*Server, *markov.Engine) {
	t.Helper()
	hasher, err := privacy.NewHasher([]byte("markov-api-test-salt-32-bytes-min"))
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	st := store.NewMemoryStore(store.DefaultMemoryConfig())
	pipe, err := engine.NewPipeline(engine.Config{Hasher: hasher, Store: st})
	if err != nil {
		st.Close()
		t.Fatalf("NewPipeline: %v", err)
	}
	eng, err := markov.NewEngine(
		markov.WithMode(markov.ModeEnforce),
		markov.WithStore(st),
		markov.WithEvaluator(pipe),
	)
	if err != nil {
		st.Close()
		t.Fatalf("NewEngine: %v", err)
	}

	srv, err := NewServer(ServerConfig{
		Engine:       eng,
		RuleMetaFn:   pipe.RuleSetMeta,
		APIKey:       apiKey,
		MaxBodyBytes: maxBody,
	})
	if err != nil {
		eng.Close()
		t.Fatalf("NewServer: %v", err)
	}
	return srv, eng
}

func TestAPI_EvaluateAndProbes(t *testing.T) {
	srv, eng := newTestServer(t, "secret-key-123", 1<<20)
	defer eng.Close()
	h := srv.Handler()

	// 1. /healthz (unauthenticated)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. /readyz (healthy)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. /v1/evaluate without Bearer token -> 401
	body := `{"account_id":"acct-1","event_state":"CASHOUT","amount_minor":500000,"phone":"08031234567"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/evaluate", strings.NewReader(body))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// 4. /v1/evaluate with valid Bearer token -> 200 ALLOW
	req = httptest.NewRequest(http.MethodPost, "/v1/evaluate", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret-key-123")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var dec markov.Decision
	if err := json.Unmarshal(rec.Body.Bytes(), &dec); err != nil {
		t.Fatalf("unmarshal decision: %v", err)
	}
	if dec.Action != markov.ActionAllow || dec.RequestID == "" {
		t.Fatalf("unexpected decision: %+v", dec)
	}

	// 5. Unknown JSON field -> 400
	req = httptest.NewRequest(http.MethodPost, "/v1/evaluate", strings.NewReader(`{"unknown_field":true}`))
	req.Header.Set("Authorization", "Bearer secret-key-123")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", rec.Code)
	}

	// 6. /readyz after eng.Close() -> 503
	_ = eng.Close()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after Close, got %d", rec.Code)
	}
}

func TestAPI_MaxBodyLimit(t *testing.T) {
	srv, eng := newTestServer(t, "", 64)
	defer eng.Close()

	oversized := `{"account_id":"` + strings.Repeat("a", 128) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/evaluate", strings.NewReader(oversized))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Payload Too Large, got %d", rec.Code)
	}
}