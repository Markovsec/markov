package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Markovsec/markov/pkg/routes"
)

const proxyTestYAML = `
schema_version: "2.0"
server:
  mode: shadow
route_defaults:
  on_block_status: 403
  on_step_up_status: 428
  max_body_bytes: 256
routes:
  - id: "otp_shadow"
    match: "POST /api/v1/otp/send"
    event_state: "otp.requested"
    mode: shadow
    est_cost_minor: 630
    currency: "NGN"
    fields:
      phone: "body.phone"
      account_id: "body.user_id"

  - id: "payout_enforce"
    match: "POST /api/v1/withdrawals"
    event_state: "payment.payout"
    mode: enforce
    on_block_status: 429
    on_step_up_status: 428
    fields:
      account_id: "headers.x-user-id"
      amount_minor: "body.amount_kobo"

  - id: "kyc_enforce"
    match: "POST /api/v1/kyc/verify"
    event_state: "kyc.pre_check"
    mode: enforce
    fields:
      account_id: "body.user_id"
`

func newTestRegistry(t *testing.T, yamlCfg string) *routes.Registry {
	t.Helper()
	reg, err := routes.LoadFromYAML([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("LoadFromYAML failed: %v", err)
	}
	return reg
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNewValidation(t *testing.T) {
	reg := newTestRegistry(t, proxyTestYAML)
	eval := EvaluatorFunc(func(context.Context, *routes.EvaluateRequest) (Decision, error) {
		return Decision{Action: "ALLOW"}, nil
	})

	cases := []struct {
		name string
		cfg  Config
	}{
		{name: "missing upstream", cfg: Config{Routes: reg, Evaluator: eval}},
		{name: "bad scheme", cfg: Config{UpstreamURL: "ftp://example.com", Routes: reg, Evaluator: eval}},
		{name: "missing host", cfg: Config{UpstreamURL: "http://", Routes: reg, Evaluator: eval}},
		{name: "missing routes", cfg: Config{UpstreamURL: "http://127.0.0.1:9000", Evaluator: eval}},
		{name: "missing evaluator", cfg: Config{UpstreamURL: "http://127.0.0.1:9000", Routes: reg}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestProxyRoutingAndSecurity(t *testing.T) {
	reg := newTestRegistry(t, proxyTestYAML)

	var evalCalls atomic.Int64
	var seenHeaders atomic.Value

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenHeaders.Store(r.Header.Clone())
		w.Header().Set("X-Upstream-Host", r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer upstream.Close()

	eval := EvaluatorFunc(func(_ context.Context, req *routes.EvaluateRequest) (Decision, error) {
		evalCalls.Add(1)
		switch req.EventState {
		case "otp.requested":
			// Even if evaluator returns BLOCK, shadow mode must never block.
			return Decision{Action: "BLOCK", EffectiveAction: "BLOCK", Score: 99}, nil
		case "payment.payout":
			if req.AmountMinor >= 50_000_000 {
				return Decision{Action: "BLOCK", EffectiveAction: "BLOCK", Score: 95}, nil
			}
			if req.AmountMinor >= 10_000_000 {
				return Decision{Action: "STEP_UP", EffectiveAction: "STEP_UP", Score: 72}, nil
			}
			return Decision{Action: "ALLOW", EffectiveAction: "ALLOW", Score: 10}, nil
		default:
			return Decision{Action: "ALLOW", EffectiveAction: "ALLOW", Score: 5}, nil
		}
	})

	h, err := New(Config{
		UpstreamURL:  upstream.URL,
		Routes:       reg,
		Evaluator:    eval,
		EvalTimeout:  50 * time.Millisecond,
		PreserveHost: true,
		Logger:       discardLogger(),
	})
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	t.Run("unguarded route skips evaluator, strips forged X-Markov headers, and preserves Host", func(t *testing.T) {
		payload := `{"ping":"pong"}`
		req := httptest.NewRequest(http.MethodGet, "/healthz", strings.NewReader(payload))
		req.Host = "api.example.ng"
		req.Header.Set(headerMarkovAction, "BLOCK")
		req.Header.Set(headerMarkovRouteID, "forged_route")
		req.Header.Set(headerMarkovMode, "enforce")
		req.Header.Set(headerMarkovFailOpn, "true")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if rec.Body.String() != payload {
			t.Fatalf("expected passthrough body %q, got %q", payload, rec.Body.String())
		}
		if got := rec.Header().Get("X-Upstream-Host"); got != "api.example.ng" {
			t.Fatalf("expected preserved Host api.example.ng, got %q", got)
		}
		if evalCalls.Load() != 0 {
			t.Fatalf("expected 0 evaluator calls on unguarded route, got %d", evalCalls.Load())
		}

		hdrs := seenHeaders.Load().(http.Header)
		for _, k := range []string{headerMarkovAction, headerMarkovRouteID, headerMarkovMode, headerMarkovFailOpn} {
			if got := hdrs.Get(k); got != "" {
				t.Fatalf("forged header %s leaked to upstream: %q", k, got)
			}
		}
	})

	t.Run("shadow mode forwards request and injects authentic Markov headers", func(t *testing.T) {
		payload := `{"phone":"+2348031234567","user_id":"usr_1"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/otp/send", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(headerMarkovAction, "FORGED")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("shadow route must not block, got %d", rec.Code)
		}
		if rec.Body.String() != payload {
			t.Fatalf("body not restored cleanly: got %q", rec.Body.String())
		}
		hdrs := seenHeaders.Load().(http.Header)
		if hdrs.Get(headerMarkovAction) != "BLOCK" || hdrs.Get(headerMarkovMode) != "shadow" || hdrs.Get(headerMarkovFailOpn) != "false" {
			t.Fatalf("unexpected injected headers: %+v", hdrs)
		}
	})

	t.Run("enforce mode BLOCK returns route on_block_status without hitting upstream", func(t *testing.T) {
		before := evalCalls.Load()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/withdrawals", strings.NewReader(`{"amount_kobo":90000000}`))
		req.Header.Set("X-User-Id", "usr_9")
		req.Header.Set(headerRequestID, "req_block_test")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429, got %d", rec.Code)
		}
		if evalCalls.Load() != before+1 {
			t.Fatalf("expected 1 evaluator call")
		}
		var body decisionErrorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if body.Code != "markov_blocked" || body.RequestID != "req_block_test" {
			t.Fatalf("unexpected block payload: %+v", body)
		}
	})

	t.Run("enforce mode STEP_UP returns 428 JSON", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/withdrawals", strings.NewReader(`{"amount_kobo":25000000}`))
		req.Header.Set("X-User-Id", "usr_9")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusPreconditionRequired {
			t.Fatalf("expected 428, got %d", rec.Code)
		}
		var body decisionErrorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if body.Code != "markov_step_up_required" || body.RequestID == "" {
			t.Fatalf("unexpected step-up payload: %+v", body)
		}
	})
}

func TestFailOpenHardening(t *testing.T) {
	reg := newTestRegistry(t, proxyTestYAML)

	var seenHeaders atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenHeaders.Store(r.Header.Clone())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer upstream.Close()

	t.Run("15ms evaluator timeout fails open upstream", func(t *testing.T) {
		slowEval := EvaluatorFunc(func(ctx context.Context, _ *routes.EvaluateRequest) (Decision, error) {
			<-ctx.Done()
			return Decision{}, ctx.Err()
		})
		h, err := New(Config{
			UpstreamURL: upstream.URL,
			Routes:      reg,
			Evaluator:   slowEval,
			EvalTimeout: DefaultEvalTimeout,
			Logger:      discardLogger(),
		})
		if err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodPost, "/api/v1/kyc/verify", strings.NewReader(`{"user_id":"usr_1"}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected fail-open 200, got %d", rec.Code)
		}
		hdrs := seenHeaders.Load().(http.Header)
		if hdrs.Get(headerMarkovFailOpn) != "true" || hdrs.Get(headerMarkovAction) != "ALLOW" {
			t.Fatalf("expected fail-open headers, got %+v", hdrs)
		}
		if h.Stats().FailOpenTotal != 1 {
			t.Fatalf("expected FailOpenTotal=1, got %d", h.Stats().FailOpenTotal)
		}
	})

	t.Run("evaluator panic fails open without crashing server", func(t *testing.T) {
		panicEval := EvaluatorFunc(func(context.Context, *routes.EvaluateRequest) (Decision, error) {
			panic("redis pool exploded")
		})
		h, err := New(Config{
			UpstreamURL: upstream.URL,
			Routes:      reg,
			Evaluator:   panicEval,
			Logger:      discardLogger(),
		})
		if err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodPost, "/api/v1/kyc/verify", strings.NewReader(`{"user_id":"usr_1"}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected panic fail-open 200, got %d", rec.Code)
		}
		if h.Stats().FailOpenTotal != 1 {
			t.Fatalf("expected FailOpenTotal=1, got %d", h.Stats().FailOpenTotal)
		}
	})

	t.Run("oversized body fails open and still forwards full body upstream", func(t *testing.T) {
		var evalCalled atomic.Bool
		eval := EvaluatorFunc(func(context.Context, *routes.EvaluateRequest) (Decision, error) {
			evalCalled.Store(true)
			return Decision{Action: "BLOCK", EffectiveAction: "BLOCK"}, nil
		})
		h, err := New(Config{
			UpstreamURL: upstream.URL,
			Routes:      reg,
			Evaluator:   eval,
			Logger:      discardLogger(),
		})
		if err != nil {
			t.Fatal(err)
		}

		largePayload := `{"user_id":"usr_1","pad":"` + strings.Repeat("x", 1024) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/kyc/verify", strings.NewReader(largePayload))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on oversized body fail-open, got %d", rec.Code)
		}
		if evalCalled.Load() {
			t.Fatal("expected evaluator to be skipped on oversized body")
		}
		if rec.Body.String() != largePayload {
			t.Fatalf("expected full restored body upstream, got %d bytes", rec.Body.Len())
		}
		if h.Stats().FailOpenTotal != 1 {
			t.Fatalf("expected FailOpenTotal=1, got %d", h.Stats().FailOpenTotal)
		}
	})

	t.Run("upstream 502 error increments UpstreamErrorTotal", func(t *testing.T) {
		eval := EvaluatorFunc(func(context.Context, *routes.EvaluateRequest) (Decision, error) {
			return Decision{Action: "ALLOW"}, nil
		})
		h, err := New(Config{
			UpstreamURL: "http://127.0.0.1:1", // Unreachable port
			Routes:      reg,
			Evaluator:   eval,
			Logger:      discardLogger(),
		})
		if err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
		if h.Stats().UpstreamErrorTotal != 1 {
			t.Fatalf("expected UpstreamErrorTotal=1, got %d", h.Stats().UpstreamErrorTotal)
		}
	})
}

func TestConcurrentProxyWithRouteReload(t *testing.T) {
	reg := newTestRegistry(t, proxyTestYAML)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	eval := EvaluatorFunc(func(_ context.Context, req *routes.EvaluateRequest) (Decision, error) {
		if req.AccountID == "blocked_user" {
			return Decision{Action: "BLOCK", EffectiveAction: "BLOCK"}, nil
		}
		return Decision{Action: "ALLOW", EffectiveAction: "ALLOW"}, nil
	})

	h, err := New(Config{
		UpstreamURL: upstream.URL,
		Routes:      reg,
		Evaluator:   eval,
		EvalTimeout: DefaultEvalTimeout,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					var buf bytes.Buffer
					buf.WriteString(`{"user_id":"usr_ok","phone":"+2348031234567"}`)
					req := httptest.NewRequest(http.MethodPost, "/api/v1/otp/send", &buf)
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					_ = h.Stats()
				}
			}
		}(i)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		altYAML := strings.Replace(proxyTestYAML, "mode: shadow", "mode: enforce", 1)
		for i := 0; i < 25; i++ {
			if i%2 == 0 {
				_ = reg.ReloadFromYAML([]byte(altYAML))
			} else {
				_ = reg.ReloadFromYAML([]byte(proxyTestYAML))
			}
		}
		close(stop)
	}()

	wg.Wait()
	if !errors.Is(context.Canceled, context.Canceled) {
		t.Fatal("unreachable")
	}
}
