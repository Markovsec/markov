package routes

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultManifestCacheMaxAge = 30 * time.Second
	manifestVaryHeader         = "Authorization, X-Markov-Key"
	manifestAllowHeader        = http.MethodGet + ", " + http.MethodHead
)

var (
	errJSONMethodNotAllowed = []byte(`{"error":"method not allowed","code":"method_not_allowed"}`)
	errJSONRegistryNotReady = []byte(`{"error":"route registry is not initialized","code":"registry_not_ready"}`)
)

type handlerOptions struct {
	cacheMaxAge time.Duration
	maxAgeSet   bool
}

// HandlerOption configures optional HTTP behavior on ManifestHandler.
type HandlerOption func(*handlerOptions)

// WithCacheMaxAge sets the private Cache-Control max-age for 200/304 manifest responses.
// Passing a duration <= 0 sets "private, no-cache" so clients revalidate via ETag on every poll.
func WithCacheMaxAge(d time.Duration) HandlerOption {
	return func(o *handlerOptions) {
		o.cacheMaxAge = d
		o.maxAgeSet = true
	}
}

// ManifestHandler serves GET and HEAD /v1/routes/manifest using pre-marshaled
// snapshot bytes and RFC 9110 ETag / 304 Not Modified validation.
// Mount this behind your MARKOV_API_KEY auth middleware so internal route layouts stay private.
func (r *Registry) ManifestHandler(opts ...HandlerOption) http.HandlerFunc {
	cfg := handlerOptions{cacheMaxAge: defaultManifestCacheMaxAge}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	cacheControl := formatCacheControl(cfg.cacheMaxAge)

	return func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Vary", manifestVaryHeader)

		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			h.Set("Allow", manifestAllowHeader)
			h.Set("Cache-Control", "no-store")
			writeJSONResponse(w, req.Method, http.StatusMethodNotAllowed, errJSONMethodNotAllowed)
			return
		}

		if r == nil {
			h.Set("Cache-Control", "no-store")
			writeJSONResponse(w, req.Method, http.StatusServiceUnavailable, errJSONRegistryNotReady)
			return
		}

		payload, etag := r.ManifestBytes()
		if len(payload) == 0 {
			h.Set("Cache-Control", "no-store")
			writeJSONResponse(w, req.Method, http.StatusServiceUnavailable, errJSONRegistryNotReady)
			return
		}

		h.Set("Cache-Control", cacheControl)
		h.Set("X-Markov-Schema-Version", ManifestSchemaVersion)

		if etag != "" {
			h.Set("ETag", etag)
			if ifNoneMatchMatches(req.Header.Values("If-None-Match"), etag) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}

		writeJSONResponse(w, req.Method, http.StatusOK, payload)
	}
}

func formatCacheControl(d time.Duration) string {
	secs := int64(d / time.Second)
	if secs <= 0 {
		return "private, no-cache"
	}
	return fmt.Sprintf("private, max-age=%d, must-revalidate", secs)
}

func writeJSONResponse(w http.ResponseWriter, method string, status int, payload []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.FormatInt(int64(len(payload)), 10))
	w.WriteHeader(status)
	if method == http.MethodHead {
		return
	}
	_, _ = w.Write(payload)
}

// ifNoneMatchMatches evaluates If-None-Match headers using RFC 9110 Section 13.1.2
// weak comparison, supporting "*", weak ETags (W/"..."), and comma-separated lists.
func ifNoneMatchMatches(headerValues []string, serverETag string) bool {
	if len(headerValues) == 0 || serverETag == "" {
		return false
	}
	target := stripWeakPrefix(strings.TrimSpace(serverETag))
	if target == "" {
		return false
	}

	for _, rawHeader := range headerValues {
		s := strings.TrimSpace(rawHeader)
		if s == "" {
			continue
		}
		if s == "*" {
			return true
		}

		// Scan comma-separated entity-tags while respecting quoted strings.
		inQuotes := false
		start := 0
		for i := 0; i <= len(s); i++ {
			if i < len(s) && s[i] == '"' {
				inQuotes = !inQuotes
				continue
			}
			if i == len(s) || (!inQuotes && s[i] == ',') {
				token := strings.TrimSpace(s[start:i])
				start = i + 1
				if token == "" {
					continue
				}
				if token == "*" || stripWeakPrefix(token) == target {
					return true
				}
			}
		}
	}

	return false
}

func stripWeakPrefix(etag string) string {
	if strings.HasPrefix(etag, "W/") {
		return strings.TrimSpace(etag[2:])
	}
	return etag
}
