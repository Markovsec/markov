package routes

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const sampleYAML = `
schema_version: "2.0"
server:
  mode: shadow
privacy:
  ip_truncate_cidr: 24
  ipv6_truncate_cidr: 48
  trusted_proxies:
    - "10.0.0.0/8"
    - "172.16.0.0/12"
route_defaults:
  on_block_status: 403
  on_step_up_status: 428
  max_body_bytes: 16384
  middleware_timeout_ms: 150
routes:
  - id: "otp_send"
    match: "POST /api/v1/otp/send"
    event_state: "otp.requested"
    mode: enforce
    est_cost_minor: 630
    currency: "NGN"
    on_block_status: 429
    max_body_bytes: 256
    required_fields: ["phone", "account_id"]
    tags: ["Spend_Firewall", "front_door", "front_door"]
    fields:
      phone: "body.user.phone"
      account_id: "body.user_id"
      device_hash: "headers.x-device-id"

  - match: "POST /api/v1/accounts/:acct_id/withdrawals"
    event_state: "payment.payout"
    currency: "ngn"
    fields:
      account_id: "params.acct_id"
      amount_minor: "body.amount_kobo"
      destination_account: "body.bank.account_number"
      destination_bank_code: "body.bank.bank_code"
      referral_code: "query.ref"

  - match: "POST /api/v1/accounts/me/:action"
    event_state: "account.self_action"
    fields:
      account_id: "headers.x-user-id"

  - match: "POST /api/v1/disabled"
    enabled: false
    event_state: "disabled.event"
`

func TestLoadAndExtract(t *testing.T) {
	reg, err := LoadFromYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("LoadFromYAML failed: %v", err)
	}
	if reg.Mode() != ModeShadow {
		t.Fatalf("expected global mode %q, got %q", ModeShadow, reg.Mode())
	}
	// Disabled route must be excluded from the compiled snapshot.
	if reg.RouteCount() != 3 {
		t.Fatalf("expected 3 enabled routes, got %d", reg.RouteCount())
	}

	t.Run("static route with nested body, canonical header, per-route mode, and trusted proxy XFF", func(t *testing.T) {
		hdr := http.Header{}
		hdr.Set("x-device-id", "dev_abc123")
		// Attacker prepends 1.2.3.4; real client is 197.210.55.88; ALB hop is 10.0.1.5 (trusted).
		hdr.Add("X-Forwarded-For", "1.2.3.4, 197.210.55.88")
		hdr.Add("X-Forwarded-For", "10.0.1.5")

		req, route, matched, err := reg.Extract(RawInput{
			RequestID: "req_01",
			TenantID:  "ten_ng_01",
			Method:    http.MethodPost,
			Path:      "/api/v1/otp/send/",
			Headers:   hdr,
			BodyBytes: []byte(`{"user_id":"usr_42","user":{"phone":"+2348031234567"}}`),
		})
		if err != nil || !matched {
			t.Fatalf("expected match without error, got matched=%v err=%v", matched, err)
		}
		if route.ID != "otp_send" || route.Mode != ModeEnforce || route.OnBlockStatus != 429 {
			t.Fatalf("unexpected compiled route metadata: id=%q mode=%q block=%d", route.ID, route.Mode, route.OnBlockStatus)
		}
		if tags := route.TagsCopy(); len(tags) != 2 || tags[0] != "front_door" || tags[1] != "spend_firewall" {
			t.Fatalf("expected deduplicated lowercase sorted tags, got %v", tags)
		}
		if req.RouteID != "otp_send" || req.TenantID != "ten_ng_01" || req.EventState != "otp.requested" {
			t.Fatalf("unexpected metadata: route_id=%q tenant=%q state=%q", req.RouteID, req.TenantID, req.EventState)
		}
		if req.EstCostMinor != 630 || req.Currency != "NGN" || req.Phone != "+2348031234567" || req.AccountID != "usr_42" {
			t.Fatalf("unexpected extracted OTP fields: cost=%d curr=%q phone=%q acct=%q", req.EstCostMinor, req.Currency, req.Phone, req.AccountID)
		}
		if req.DeviceHash != "dev_abc123" || req.IPSubnet != "197.210.55.0/24" {
			t.Fatalf("unexpected device/subnet: device=%q subnet=%q", req.DeviceHash, req.IPSubnet)
		}
	})

	t.Run("parameterized route with lazy path query parsing and exact int64 precision", func(t *testing.T) {
		// 9007199254740993 exceeds float64 exact integer precision (2^53+1); UseNumber must preserve it.
		payoutReq, route, matched, err := reg.Extract(RawInput{
			Method:    http.MethodPost,
			Path:      "/api/v1/accounts/acct_99/withdrawals?ref=REF_ABJ",
			Query:     nil, // Force lazy query parsing from Path.
			BodyBytes: []byte(`{"amount_kobo":9007199254740993,"bank":{"account_number":"0123456789","bank_code":"058"}}`),
			ClientIP:  "2001:db8:abcd:1234::5",
		})
		if err != nil || !matched {
			t.Fatalf("expected payout match, got matched=%v err=%v", matched, err)
		}
		if route.Mode != ModeShadow {
			t.Fatalf("expected inherited global mode %q, got %q", ModeShadow, route.Mode)
		}
		if payoutReq.AccountID != "acct_99" || payoutReq.AmountMinor != 9007199254740993 {
			t.Fatalf("unexpected account/amount: acct=%q amount=%d", payoutReq.AccountID, payoutReq.AmountMinor)
		}
		if payoutReq.DestinationAccount != "0123456789" || payoutReq.DestinationBankCode != "058" || payoutReq.ReferralCode != "REF_ABJ" {
			t.Fatalf("unexpected destination/ref: acct=%q bank=%q ref=%q", payoutReq.DestinationAccount, payoutReq.DestinationBankCode, payoutReq.ReferralCode)
		}
		if payoutReq.IPSubnet != "2001:db8:abcd::/48" {
			t.Fatalf("expected /48 IPv6 subnet, got %q", payoutReq.IPSubnet)
		}
	})

	t.Run("parameterized specificity orders literal segments before wildcards", func(t *testing.T) {
		route, params, ok := reg.Match(http.MethodPost, "/api/v1/accounts/me/withdrawals")
		if !ok {
			t.Fatal("expected route match")
		}
		if route.EventState != "account.self_action" {
			t.Fatalf("expected literal /me/:action route to win, got %q", route.EventState)
		}
		if params["action"] != "withdrawals" {
			t.Fatalf("expected param action=withdrawals, got %v", params)
		}
	})

	t.Run("fallback account_id satisfies required_fields when mapped field is absent", func(t *testing.T) {
		req, _, matched, err := reg.Extract(RawInput{
			Method:            http.MethodPost,
			Path:              "/api/v1/otp/send",
			BodyBytes:         []byte(`{"user":{"phone":"+2348099999999"}}`),
			FallbackAccountID: "usr_from_session",
		})
		if err != nil || !matched {
			t.Fatalf("expected fallback account_id to satisfy required_fields, got matched=%v err=%v", matched, err)
		}
		if req.AccountID != "usr_from_session" {
			t.Fatalf("expected usr_from_session, got %q", req.AccountID)
		}
	})

	t.Run("unguarded and disabled routes skip without decoding body", func(t *testing.T) {
		for _, p := range []string{"/healthz", "/api/v1/disabled"} {
			_, _, matched, err := reg.Extract(RawInput{
				Method:    http.MethodPost,
				Path:      p,
				BodyBytes: []byte(`{not-valid-json`),
			})
			if err != nil || matched {
				t.Fatalf("expected %s to skip cleanly, got matched=%v err=%v", p, matched, err)
			}
		}
	})
}

func TestSecurityAndPrivacyHardening(t *testing.T) {
	reg, err := LoadFromYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("LoadFromYAML failed: %v", err)
	}

	t.Run("path traversal tricks cannot bypass guarded routes", func(t *testing.T) {
		trickyPaths := []string{
			"/api/v1//otp/send",
			"/api/v1/./otp/send/",
			"/api/v1/other/../otp/send",
			"/api/v1/a/b/../../otp/send?foo=bar#frag",
		}
		for _, p := range trickyPaths {
			route, _, ok := reg.Match(http.MethodPost, p)
			if !ok || route.ID != "otp_send" {
				t.Fatalf("path %q bypassed guarded route otp_send (matched=%v)", p, ok)
			}
		}
	})

	t.Run("oversized body rejected with ErrBodyTooLarge before decoding", func(t *testing.T) {
		oversized := append([]byte(`{"user_id":"u1","pad":"`), bytes.Repeat([]byte("a"), 300)...)
		oversized = append(oversized, []byte(`"}`)...)

		_, _, matched, err := reg.Extract(RawInput{
			Method:    http.MethodPost,
			Path:      "/api/v1/otp/send",
			BodyBytes: oversized,
		})
		if !matched || !errors.Is(err, ErrBodyTooLarge) {
			t.Fatalf("expected ErrBodyTooLarge, got matched=%v err=%v", matched, err)
		}
	})

	t.Run("trailing JSON tokens rejected with ErrInvalidBody", func(t *testing.T) {
		_, _, matched, err := reg.Extract(RawInput{
			Method:    http.MethodPost,
			Path:      "/api/v1/otp/send",
			BodyBytes: []byte(`{"user_id":"u1","user":{"phone":"+234803"}}{"injected":true}`),
		})
		if !matched || !errors.Is(err, ErrInvalidBody) {
			t.Fatalf("expected ErrInvalidBody on trailing JSON, got matched=%v err=%v", matched, err)
		}
	})

	t.Run("missing required field returns ErrMissingRequiredField", func(t *testing.T) {
		_, _, matched, err := reg.Extract(RawInput{
			Method:    http.MethodPost,
			Path:      "/api/v1/otp/send",
			BodyBytes: []byte(`{"user_id":"u1"}`),
		})
		if !matched || !errors.Is(err, ErrMissingRequiredField) {
			t.Fatalf("expected ErrMissingRequiredField, got matched=%v err=%v", matched, err)
		}
		var extErr *ExtractionError
		if !errors.As(err, &extErr) || extErr.Field != FieldPhone {
			t.Fatalf("expected ExtractionError for field %q, got %#v", FieldPhone, err)
		}
	})

	t.Run("control characters and negative minor units rejected with ErrInvalidFieldValue", func(t *testing.T) {
		_, _, _, err := reg.Extract(RawInput{
			Method:    http.MethodPost,
			Path:      "/api/v1/otp/send",
			BodyBytes: []byte(`{"user_id":"usr\r\ninjected","user":{"phone":"+2348031234567"}}`),
		})
		if !errors.Is(err, ErrInvalidFieldValue) {
			t.Fatalf("expected ErrInvalidFieldValue for CRLF injection, got %v", err)
		}

		_, _, _, err = reg.Extract(RawInput{
			Method:    http.MethodPost,
			Path:      "/api/v1/accounts/acct_1/withdrawals",
			BodyBytes: []byte(`{"amount_kobo":-500}`),
		})
		if !errors.Is(err, ErrInvalidFieldValue) {
			t.Fatalf("expected ErrInvalidFieldValue for negative amount_minor, got %v", err)
		}
	})

	t.Run("PII is strictly redacted from String, slog.LogValuer, and ExtractionError", func(t *testing.T) {
		secretPhone := "+2348039876543"
		secretNIN := "48291038419"
		secretBVN := "22233344455"
		secretEmail := "victim@example.com"
		secretAcct := "0123456789"
		secretName := "Usman Ojonimi"

		req := EvaluateRequest{
			RequestID:          "req_pii_1",
			Route:              "/api/v1/withdrawals",
			Method:             http.MethodPost,
			EventState:         "payment.payout",
			AccountID:          "usr_99",
			Phone:              secretPhone,
			NIN:                secretNIN,
			BVN:                secretBVN,
			Email:              secretEmail,
			DestinationAccount: secretAcct,
			DeclaredName:       secretName,
			AccountName:        secretName,
			IPSubnet:           "102.89.33.0/24",
		}

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		logger.Info("eval", "req", req)

		combined := req.String() + "\n" + logBuf.String()
		for _, secret := range []string{secretPhone, secretNIN, secretBVN, secretEmail, secretAcct, secretName} {
			if strings.Contains(combined, secret) {
				t.Fatalf("PII secret %q leaked into log/string output: %s", secret, combined)
			}
		}

		// Invalid PII value (object instead of scalar) must not echo secret contents in error text.
		_, _, _, err := reg.Extract(RawInput{
			Method:    http.MethodPost,
			Path:      "/api/v1/otp/send",
			BodyBytes: []byte(`{"user_id":"u1","user":{"phone":{"raw":"` + secretPhone + `"}}}`),
		})
		if !errors.Is(err, ErrInvalidFieldValue) {
			t.Fatalf("expected ErrInvalidFieldValue, got %v", err)
		}
		if strings.Contains(err.Error(), secretPhone) {
			t.Fatalf("PII secret leaked into ExtractionError: %s", err.Error())
		}
	})

	t.Run("explicit /32 and IPv4-mapped IPv6 CIDRs are clamped to privacy bounds", func(t *testing.T) {
		if got := TruncateIPToSubnet("102.89.33.14/32"); got != "102.89.33.0/24" {
			t.Fatalf("expected 102.89.33.0/24, got %q", got)
		}
		if got := TruncateIPToSubnet("::ffff:102.89.33.14/128"); got != "102.89.33.0/24" {
			t.Fatalf("expected unmapped 102.89.33.0/24, got %q", got)
		}
		if got := TruncateIPToSubnet("[2001:db8:abcd:ef01::1]:443"); got != "2001:db8:abcd::/48" {
			t.Fatalf("expected 2001:db8:abcd::/48, got %q", got)
		}
	})
}

func TestManifestHandlerHTTPCompliance(t *testing.T) {
	reg, err := LoadFromYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("LoadFromYAML failed: %v", err)
	}

	h := reg.ManifestHandler()

	// 1. GET returns 200, security/cache headers, ETag, and valid JSON payload.
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/v1/routes/manifest", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec1.Code)
	}
	etag := rec1.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected non-empty ETag")
	}
	if got := rec1.Header().Get("Vary"); got != "Authorization, X-Markov-Key" {
		t.Fatalf("unexpected Vary header: %q", got)
	}
	if got := rec1.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("unexpected X-Content-Type-Options: %q", got)
	}
	if got := rec1.Header().Get("Cache-Control"); got != "private, max-age=30, must-revalidate" {
		t.Fatalf("unexpected Cache-Control: %q", got)
	}

	var m Manifest
	if err := json.Unmarshal(rec1.Body.Bytes(), &m); err != nil {
		t.Fatalf("manifest JSON unmarshal failed: %v", err)
	}
	if m.RouteCount != 3 || len(m.Routes) != 3 || m.Mode != ModeShadow || m.DefaultTimeoutMs != 150 {
		t.Fatalf("unexpected manifest payload: %+v", m)
	}

	// 2. HEAD returns 200 with matching Content-Length and empty body.
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, "/v1/routes/manifest", nil))
	if recHead.Code != http.StatusOK {
		t.Fatalf("expected HEAD 200, got %d", recHead.Code)
	}
	if recHead.Body.Len() != 0 {
		t.Fatalf("expected empty HEAD body, got %d bytes", recHead.Body.Len())
	}
	if recHead.Header().Get("Content-Length") != rec1.Header().Get("Content-Length") {
		t.Fatalf("HEAD Content-Length %q != GET %q", recHead.Header().Get("Content-Length"), rec1.Header().Get("Content-Length"))
	}

	// 3. RFC 9110 If-None-Match variants: exact, weak, comma list, and wildcard.
	inmMatches := []string{
		etag,
		"W/" + etag,
		`"other-etag", W/` + etag + `, "third"`,
		"*",
	}
	for _, inm := range inmMatches {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/v1/routes/manifest", nil)
		r.Header.Set("If-None-Match", inm)
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("expected 304 empty body for If-None-Match %q, got %d (%d bytes)", inm, rec.Code, rec.Body.Len())
		}
	}

	// Non-matching ETag returns full 200 response.
	recMiss := httptest.NewRecorder()
	rMiss := httptest.NewRequest(http.MethodGet, "/v1/routes/manifest", nil)
	rMiss.Header.Set("If-None-Match", `"stale-etag"`)
	h.ServeHTTP(recMiss, rMiss)
	if recMiss.Code != http.StatusOK {
		t.Fatalf("expected 200 on stale ETag, got %d", recMiss.Code)
	}

	// 4. Unsupported HTTP method returns 405 JSON with Allow header.
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/v1/routes/manifest", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", recPost.Code)
	}
	if got := recPost.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("unexpected Allow header: %q", got)
	}

	// 5. WithCacheMaxAge(0) produces private, no-cache.
	recNoCache := httptest.NewRecorder()
	reg.ManifestHandler(WithCacheMaxAge(0)).ServeHTTP(recNoCache, httptest.NewRequest(http.MethodGet, "/v1/routes/manifest", nil))
	if got := recNoCache.Header().Get("Cache-Control"); got != "private, no-cache" {
		t.Fatalf("expected private, no-cache, got %q", got)
	}

	// 6. Nil and uninitialized registries return 503 JSON safely.
	for _, uninit := range []*Registry{nil, {}} {
		rec := httptest.NewRecorder()
		uninit.ManifestHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/routes/manifest", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 for uninitialized registry, got %d", rec.Code)
		}
	}

	// 7. Defensive clone: mutating Manifest() must not corrupt internal state.
	mCopy, _ := reg.Manifest()
	mCopy.Routes[0].Fields["phone"] = "MUTATED"
	mFresh, _ := reg.Manifest()
	if mFresh.Routes[0].Fields["phone"] == "MUTATED" {
		t.Fatal("mutating returned Manifest corrupted Registry snapshot")
	}
}

func TestValidationRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name: "duplicate parameterized route",
			yaml: `
routes:
  - match: "POST /users/:id/otp"
    event_state: "otp.requested"
  - match: "POST /users/{user_id}/otp"
    event_state: "otp.requested"
`,
			wantErr: ErrDuplicateRoute,
		},
		{
			name: "duplicate explicit route id",
			yaml: `
routes:
  - id: "shared_slug"
    match: "POST /v1/a"
    event_state: "a.ev"
  - id: "shared_slug"
    match: "POST /v1/b"
    event_state: "b.ev"
`,
			wantErr: ErrDuplicateRoute,
		},
		{
			name: "unsupported target field",
			yaml: `
routes:
  - match: "POST /otp"
    event_state: "otp.requested"
    fields:
      password: "body.password"
`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "unknown path param reference",
			yaml: `
routes:
  - match: "POST /users/:id/otp"
    event_state: "otp.requested"
    fields:
      account_id: "params.wrong_name"
`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "est_cost_minor without currency",
			yaml: `
routes:
  - match: "POST /otp"
    event_state: "otp.requested"
    est_cost_minor: 630
`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "unmapped required field",
			yaml: `
routes:
  - match: "POST /otp"
    event_state: "otp.requested"
    required_fields: ["phone"]
`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "body path nesting exceeds max depth",
			yaml: `
routes:
  - match: "POST /otp"
    event_state: "otp.requested"
    fields:
      phone: "body.a.b.c.d.e.f.g.h.i"
`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "invalid trusted_proxies CIDR",
			yaml: `
privacy:
  trusted_proxies: ["not-a-cidr/99"]
routes:
  - match: "POST /otp"
    event_state: "otp.requested"
`,
			wantErr: ErrInvalidConfig,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFromYAML([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error %v for %s, got nil", tc.wantErr, tc.name)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected errors.Is(..., %v), got %v", tc.wantErr, err)
			}
			var vErr *ValidationError
			if !errors.As(err, &vErr) {
				t.Fatalf("expected *ValidationError, got %T", err)
			}
		})
	}
}

func TestReloadAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "markov.yaml")

	v1 := `
mode: shadow
routes:
  - match: "POST /api/v1/otp/send"
    event_state: "otp.requested"
    fields:
      phone: "body.phone"
`
	v2 := `
mode: enforce
routes:
  - match: "POST /api/v1/otp/send"
    event_state: "otp.requested"
    fields:
      phone: "body.phone"
  - match: "POST /api/v1/kyc/verify"
    event_state: "kyc.pre_check"
    fields:
      nin: "body.nin"
`
	if err := os.WriteFile(cfgFile, []byte(v1), 0o600); err != nil {
		t.Fatalf("write v1 failed: %v", err)
	}

	reg, err := LoadFromFile(cfgFile)
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	_, etag1 := reg.ManifestBytes()

	// Invalid reload must fail and leave the previous live snapshot intact.
	if err := os.WriteFile(cfgFile, []byte("mode: bogus_mode\nroutes: []\n"), 0o600); err != nil {
		t.Fatalf("write bad config failed: %v", err)
	}
	if err := reg.ReloadFromFile(cfgFile); err == nil {
		t.Fatal("expected invalid reload to fail")
	}
	if reg.Mode() != ModeShadow || reg.RouteCount() != 1 {
		t.Fatalf("failed reload corrupted active snapshot: mode=%q count=%d", reg.Mode(), reg.RouteCount())
	}

	// Valid reload atomically swaps routes and rotates ETag.
	if err := os.WriteFile(cfgFile, []byte(v2), 0o600); err != nil {
		t.Fatalf("write v2 failed: %v", err)
	}
	if err := reg.ReloadFromFile(cfgFile); err != nil {
		t.Fatalf("ReloadFromFile v2 failed: %v", err)
	}
	_, etag2 := reg.ManifestBytes()
	if reg.Mode() != ModeEnforce || reg.RouteCount() != 2 || etag2 == etag1 {
		t.Fatalf("reload did not apply cleanly: mode=%q count=%d etag1=%q etag2=%q", reg.Mode(), reg.RouteCount(), etag1, etag2)
	}

	// Stress concurrent reads + ManifestHandler + atomic reloads under -race.
	handler := reg.ManifestHandler()
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _, _, _ = reg.Extract(RawInput{
						Method:    http.MethodPost,
						Path:      "/api/v1/otp/send",
						BodyBytes: []byte(`{"phone":"+2348031234567"}`),
						ClientIP:  "102.89.33.14",
					})
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/routes/manifest", nil))
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if i%2 == 0 {
				_ = reg.ReloadFromYAML([]byte(v1))
			} else {
				_ = reg.ReloadFromYAML([]byte(v2))
			}
		}
		close(stop)
	}()

	wg.Wait()
}

func BenchmarkExtractStaticRoute(b *testing.B) {
	reg, err := LoadFromYAML([]byte(sampleYAML))
	if err != nil {
		b.Fatal(err)
	}
	hdr := http.Header{"X-Device-Id": {"dev_bench_1"}}
	input := RawInput{
		RequestID: "req_bench",
		Method:    http.MethodPost,
		Path:      "/api/v1/otp/send",
		Headers:   hdr,
		BodyBytes: []byte(`{"user_id":"usr_42","user":{"phone":"+2348031234567"}}`),
		ClientIP:  "102.89.33.14",
		Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, ok, err := reg.Extract(input); err != nil || !ok {
			b.Fatalf("extract failed: ok=%v err=%v", ok, err)
		}
	}
}

func BenchmarkExtractParamRoute(b *testing.B) {
	reg, err := LoadFromYAML([]byte(sampleYAML))
	if err != nil {
		b.Fatal(err)
	}
	input := RawInput{
		Method:    http.MethodPost,
		Path:      "/api/v1/accounts/acct_99/withdrawals",
		Query:     url.Values{"ref": {"REF_ABJ"}},
		BodyBytes: []byte(`{"amount_kobo":25000000,"bank":{"account_number":"0123456789","bank_code":"058"}}`),
		ClientIP:  "102.89.33.14",
		Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, ok, err := reg.Extract(input); err != nil || !ok {
			b.Fatalf("extract failed: ok=%v err=%v", ok, err)
		}
	}
}

func BenchmarkManifestHandler304(b *testing.B) {
	reg, err := LoadFromYAML([]byte(sampleYAML))
	if err != nil {
		b.Fatal(err)
	}
	h := reg.ManifestHandler()
	_, etag := reg.ManifestBytes()

	req := httptest.NewRequest(http.MethodGet, "/v1/routes/manifest", nil)
	req.Header.Set("If-None-Match", etag)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotModified {
			b.Fatalf("expected 304, got %d", rec.Code)
		}
	}
}
