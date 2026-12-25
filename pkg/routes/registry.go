package routes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxConfigFileBytes int64 = 2 * 1024 * 1024 // 2 MiB guard against accidental/malicious file bloat
	maxBodyFieldDepth  int   = 8
	maxMiddlewareMs    int   = 5000
	maxSlugLength      int   = 128
)

var allowedMethods = map[string]bool{
	http.MethodGet:    true,
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: true,
}

type privacySettings struct {
	ipv4Bits       int
	ipv6Bits       int
	trustedProxies []netip.Prefix
}

type snapshot struct {
	mode         Mode
	defaults     RouteDefaults
	privacy      privacySettings
	routes       []*CompiledRoute
	staticMap    map[string]*CompiledRoute           // key: "METHOD /exact/path"
	paramIndex   map[string]map[int][]*CompiledRoute // method -> segment count -> specificity-ordered routes
	manifest     Manifest
	manifestJSON []byte
	etag         string
}

// Registry provides lock-free route matching, pre-serialized manifest serving,
// and atomic zero-downtime SIGHUP reloads.
type Registry struct {
	snap atomic.Pointer[snapshot]
}

// NewRegistry compiles and validates a list of RouteConfigs using default server
// and privacy settings. Prefer NewRegistryFromConfig when loading full markov.yaml files.
func NewRegistry(mode Mode, cfgs []RouteConfig) (*Registry, error) {
	return NewRegistryFromConfig(FileConfig{
		Mode:   mode,
		Routes: cfgs,
	})
}

// NewRegistryFromConfig compiles and validates a full FileConfig.
func NewRegistryFromConfig(fc FileConfig) (*Registry, error) {
	s, err := compileSnapshot(fc)
	if err != nil {
		return nil, err
	}
	r := &Registry{}
	r.snap.Store(s)
	return r, nil
}

// LoadFromYAML parses the routes, mode, defaults, and privacy blocks from raw markov.yaml bytes.
func LoadFromYAML(data []byte) (*Registry, error) {
	fc, err := unmarshalConfig(data)
	if err != nil {
		return nil, err
	}
	return NewRegistryFromConfig(fc)
}

// LoadFromFile reads markov.yaml from disk (capped at 2 MiB) and builds a validated Registry.
func LoadFromFile(filePath string) (*Registry, error) {
	data, err := readConfigFile(filePath)
	if err != nil {
		return nil, err
	}
	return LoadFromYAML(data)
}

// ReloadFromYAML atomically replaces the compiled snapshot from raw YAML bytes.
// If parsing or validation fails, the existing live snapshot remains active untouched.
func (r *Registry) ReloadFromYAML(data []byte) error {
	fc, err := unmarshalConfig(data)
	if err != nil {
		return err
	}
	s, err := compileSnapshot(fc)
	if err != nil {
		return err
	}
	r.snap.Store(s)
	return nil
}

// ReloadFromFile atomically replaces the compiled routes from disk (safe to call on SIGHUP).
// If reading or validation fails, the previous snapshot remains active untouched.
func (r *Registry) ReloadFromFile(filePath string) error {
	data, err := readConfigFile(filePath)
	if err != nil {
		return err
	}
	return r.ReloadFromYAML(data)
}

// Mode returns the current global execution mode.
func (r *Registry) Mode() Mode {
	s := r.snap.Load()
	if s == nil {
		return ModeShadow
	}
	return s.mode
}

// RouteCount returns the number of active (enabled) guarded routes.
func (r *Registry) RouteCount() int {
	s := r.snap.Load()
	if s == nil {
		return 0
	}
	return len(s.routes)
}

// Routes returns a defensive slice copy of all active CompiledRoute pointers.
func (r *Registry) Routes() []*CompiledRoute {
	s := r.snap.Load()
	if s == nil {
		return nil
	}
	return slices.Clone(s.routes)
}

// Manifest returns a defensive copy of the current Manifest and its quoted HTTP ETag.
func (r *Registry) Manifest() (Manifest, string) {
	s := r.snap.Load()
	if s == nil {
		return Manifest{
			SchemaVersion:       ManifestSchemaVersion,
			Mode:                ModeShadow,
			DefaultTimeoutMs:    DefaultMiddlewareTimeoutMs,
			DefaultMaxBodyBytes: DefaultMaxBodyBytes,
		}, ""
	}
	return cloneManifest(s.manifest), s.etag
}

// ManifestBytes returns pre-marshaled JSON bytes and the quoted HTTP ETag for
// zero-allocation serving inside GET /v1/routes/manifest. Callers must not mutate the returned slice.
func (r *Registry) ManifestBytes() ([]byte, string) {
	s := r.snap.Load()
	if s == nil {
		return nil, ""
	}
	return s.manifestJSON, s.etag
}

// Match locates the active CompiledRoute for an HTTP method and request path,
// returning any extracted path parameters (e.g. :id or {id}).
// Static routes always take precedence over parameterized routes.
func (r *Registry) Match(method, rawPath string) (*CompiledRoute, map[string]string, bool) {
	s := r.snap.Load()
	if s == nil {
		return nil, nil, false
	}

	m := strings.ToUpper(strings.TrimSpace(method))
	if !allowedMethods[m] {
		return nil, nil, false
	}

	p := cleanRuntimePath(rawPath)

	// Fast path: O(1) static route lookup.
	if route, ok := s.staticMap[m+" "+p]; ok {
		return route, nil, true
	}

	// Indexed fallback: check only parameterized routes matching method and segment count.
	byCount, ok := s.paramIndex[m]
	if !ok {
		return nil, nil, false
	}
	reqSegs := splitPath(p)
	candidates := byCount[len(reqSegs)]
	if len(candidates) == 0 {
		return nil, nil, false
	}

	for _, route := range candidates {
		var params map[string]string
		matched := true
		for i, seg := range route.segments {
			if seg.isParam {
				if params == nil {
					params = make(map[string]string, 2)
				}
				params[seg.param] = reqSegs[i]
				continue
			}
			if seg.literal != reqSegs[i] {
				matched = false
				break
			}
		}
		if matched {
			return route, params, true
		}
	}

	return nil, nil, false
}

func (r *Registry) privacy() privacySettings {
	s := r.snap.Load()
	if s == nil {
		return privacySettings{
			ipv4Bits: DefaultIPv4TruncateBits,
			ipv6Bits: DefaultIPv6TruncateBits,
		}
	}
	return s.privacy
}

func readConfigFile(filePath string) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("routes: open %q: %w", filePath, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("routes: read %q: %w", filePath, err)
	}
	if int64(len(data)) > maxConfigFileBytes {
		return nil, &ValidationError{
			RouteIndex: -1,
			Reason:     fmt.Sprintf("config file %q exceeds %d bytes limit", filePath, maxConfigFileBytes),
			Err:        ErrInvalidConfig,
		}
	}
	return data, nil
}

func unmarshalConfig(data []byte) (FileConfig, error) {
	var fc FileConfig
	if err := yaml.Unmarshal(data, &fc); err != nil {
		return FileConfig{}, &ValidationError{
			RouteIndex: -1,
			Reason:     fmt.Sprintf("parse yaml: %v", err),
			Err:        ErrInvalidConfig,
		}
	}
	return fc, nil
}

func compileSnapshot(fc FileConfig) (*snapshot, error) {
	globalMode := fc.EffectiveMode()
	if !globalMode.IsValid() {
		return nil, &ValidationError{
			RouteIndex: -1,
			Field:      "mode",
			Reason:     fmt.Sprintf("unsupported execution mode %q (expected %q or %q)", globalMode, ModeShadow, ModeEnforce),
			Err:        ErrInvalidConfig,
		}
	}

	defaults, err := resolveDefaults(fc.RouteDefaults)
	if err != nil {
		return nil, err
	}

	priv, err := resolvePrivacy(fc.Privacy)
	if err != nil {
		return nil, err
	}

	s := &snapshot{
		mode:       globalMode,
		defaults:   defaults,
		privacy:    priv,
		routes:     make([]*CompiledRoute, 0, len(fc.Routes)),
		staticMap:  make(map[string]*CompiledRoute, len(fc.Routes)),
		paramIndex: make(map[string]map[int][]*CompiledRoute),
	}

	seenCanonical := make(map[string]string, len(fc.Routes))
	seenIDs := make(map[string]string, len(fc.Routes))

	for idx, cfg := range fc.Routes {
		if !cfg.IsEnabled() {
			continue
		}

		compiled, canonicalKey, err := compileRoute(idx, cfg, globalMode, defaults)
		if err != nil {
			return nil, err
		}

		if prev, exists := seenCanonical[canonicalKey]; exists {
			return nil, &ValidationError{
				RouteIndex: idx,
				Match:      cfg.Match,
				Reason:     fmt.Sprintf("duplicate route pattern conflicts with %q", prev),
				Err:        ErrDuplicateRoute,
			}
		}
		seenCanonical[canonicalKey] = cfg.Match

		if prev, exists := seenIDs[compiled.ID]; exists {
			return nil, &ValidationError{
				RouteIndex: idx,
				Match:      cfg.Match,
				Field:      "id",
				Reason:     fmt.Sprintf("duplicate route id %q conflicts with %q", compiled.ID, prev),
				Err:        ErrDuplicateRoute,
			}
		}
		seenIDs[compiled.ID] = cfg.Match

		s.routes = append(s.routes, compiled)
		if compiled.hasParam {
			segCount := len(compiled.segments)
			if s.paramIndex[compiled.Method] == nil {
				s.paramIndex[compiled.Method] = make(map[int][]*CompiledRoute)
			}
			s.paramIndex[compiled.Method][segCount] = append(s.paramIndex[compiled.Method][segCount], compiled)
		} else {
			s.staticMap[compiled.Method+" "+compiled.Pattern] = compiled
		}
	}

	// Order parameterized candidates by specificity (more literal segments first,
	// then left-to-right literal over wildcard) so /users/me/:action always beats
	// /users/:id/withdraw deterministically.
	for _, byCount := range s.paramIndex {
		for _, bucket := range byCount {
			sort.Slice(bucket, func(i, j int) bool {
				a, b := bucket[i], bucket[j]
				li, lj := countLiteralSegments(a.segments), countLiteralSegments(b.segments)
				if li != lj {
					return li > lj
				}
				for k := 0; k < len(a.segments) && k < len(b.segments); k++ {
					if a.segments[k].isParam != b.segments[k].isParam {
						return !a.segments[k].isParam
					}
				}
				return a.Pattern < b.Pattern
			})
		}
	}

	manifest, etag, manifestJSON, err := buildManifest(globalMode, defaults, s.routes)
	if err != nil {
		return nil, err
	}
	s.manifest = manifest
	s.etag = etag
	s.manifestJSON = manifestJSON
	return s, nil
}

func resolveDefaults(d RouteDefaults) (RouteDefaults, error) {
	if d.OnBlockStatus == 0 {
		d.OnBlockStatus = DefaultOnBlockStatus
	}
	if d.OnBlockStatus < 400 || d.OnBlockStatus > 599 {
		return RouteDefaults{}, &ValidationError{
			RouteIndex: -1,
			Field:      "route_defaults.on_block_status",
			Reason:     fmt.Sprintf("must be a 4xx/5xx status code (got %d)", d.OnBlockStatus),
			Err:        ErrInvalidConfig,
		}
	}

	if d.OnStepUpStatus == 0 {
		d.OnStepUpStatus = DefaultOnStepUpStatus
	}
	if d.OnStepUpStatus < 400 || d.OnStepUpStatus > 599 {
		return RouteDefaults{}, &ValidationError{
			RouteIndex: -1,
			Field:      "route_defaults.on_step_up_status",
			Reason:     fmt.Sprintf("must be a 4xx/5xx status code (got %d)", d.OnStepUpStatus),
			Err:        ErrInvalidConfig,
		}
	}

	if d.MaxBodyBytes == 0 {
		d.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if d.MaxBodyBytes < 0 || d.MaxBodyBytes > MaxAllowedBodyBytes {
		return RouteDefaults{}, &ValidationError{
			RouteIndex: -1,
			Field:      "route_defaults.max_body_bytes",
			Reason:     fmt.Sprintf("must be between 1 and %d bytes (got %d)", MaxAllowedBodyBytes, d.MaxBodyBytes),
			Err:        ErrInvalidConfig,
		}
	}

	if d.MiddlewareTimeoutMs == 0 {
		d.MiddlewareTimeoutMs = DefaultMiddlewareTimeoutMs
	}
	if d.MiddlewareTimeoutMs < 0 || d.MiddlewareTimeoutMs > maxMiddlewareMs {
		return RouteDefaults{}, &ValidationError{
			RouteIndex: -1,
			Field:      "route_defaults.middleware_timeout_ms",
			Reason:     fmt.Sprintf("must be between 1 and %d ms (got %d)", maxMiddlewareMs, d.MiddlewareTimeoutMs),
			Err:        ErrInvalidConfig,
		}
	}

	return d, nil
}

func resolvePrivacy(p PrivacyConfig) (privacySettings, error) {
	v4 := p.IPv4TruncateBits
	if v4 == 0 {
		v4 = DefaultIPv4TruncateBits
	}
	if v4 < 1 || v4 > 32 {
		return privacySettings{}, &ValidationError{
			RouteIndex: -1,
			Field:      "privacy.ip_truncate_cidr",
			Reason:     fmt.Sprintf("must be between 1 and 32 (got %d)", v4),
			Err:        ErrInvalidConfig,
		}
	}

	v6 := p.IPv6TruncateBits
	if v6 == 0 {
		v6 = DefaultIPv6TruncateBits
	}
	if v6 < 1 || v6 > 128 {
		return privacySettings{}, &ValidationError{
			RouteIndex: -1,
			Field:      "privacy.ipv6_truncate_cidr",
			Reason:     fmt.Sprintf("must be between 1 and 128 (got %d)", v6),
			Err:        ErrInvalidConfig,
		}
	}

	var prefixes []netip.Prefix
	if len(p.TrustedProxies) > 0 {
		prefixes = make([]netip.Prefix, 0, len(p.TrustedProxies))
		for _, raw := range p.TrustedProxies {
			entry := strings.TrimSpace(raw)
			if entry == "" {
				continue
			}
			if strings.Contains(entry, "/") {
				pfx, err := netip.ParsePrefix(entry)
				if err != nil {
					return privacySettings{}, &ValidationError{
						RouteIndex: -1,
						Field:      "privacy.trusted_proxies",
						Reason:     fmt.Sprintf("invalid CIDR %q: %v", entry, err),
						Err:        ErrInvalidConfig,
					}
				}
				prefixes = append(prefixes, pfx.Masked())
				continue
			}
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return privacySettings{}, &ValidationError{
					RouteIndex: -1,
					Field:      "privacy.trusted_proxies",
					Reason:     fmt.Sprintf("invalid IP/CIDR %q: %v", entry, err),
					Err:        ErrInvalidConfig,
				}
			}
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	return privacySettings{
		ipv4Bits:       v4,
		ipv6Bits:       v6,
		trustedProxies: prefixes,
	}, nil
}

func compileRoute(idx int, cfg RouteConfig, globalMode Mode, defaults RouteDefaults) (*CompiledRoute, string, error) {
	fail := func(field, reason string) (*CompiledRoute, string, error) {
		return nil, "", &ValidationError{
			RouteIndex: idx,
			Match:      cfg.Match,
			Field:      field,
			Reason:     reason,
			Err:        ErrInvalidConfig,
		}
	}

	method, pattern, err := parseMatch(cfg.Match)
	if err != nil {
		return fail("match", err.Error())
	}

	eventState := strings.TrimSpace(cfg.EventState)
	if !isValidSlug(eventState) {
		return fail("event_state", fmt.Sprintf("must be a non-empty slug [a-zA-Z0-9._-], got %q", cfg.EventState))
	}

	routeMode := globalMode
	if cfg.Mode != "" {
		if !cfg.Mode.IsValid() {
			return fail("mode", fmt.Sprintf("unsupported route mode %q (expected %q or %q)", cfg.Mode, ModeShadow, ModeEnforce))
		}
		routeMode = cfg.Mode
	}

	if cfg.EstCostMinor < 0 {
		return fail("est_cost_minor", fmt.Sprintf("cannot be negative (%d)", cfg.EstCostMinor))
	}

	currency := strings.ToUpper(strings.TrimSpace(cfg.Currency))
	if currency != "" && !isValidISO4217(currency) {
		return fail("currency", fmt.Sprintf("must be a 3-letter ISO 4217 code, got %q", cfg.Currency))
	}
	if cfg.EstCostMinor > 0 && currency == "" {
		return fail("currency", "currency is required when est_cost_minor is set")
	}

	onBlock := cfg.OnBlockStatus
	if onBlock == 0 {
		onBlock = defaults.OnBlockStatus
	}
	if onBlock < 400 || onBlock > 599 {
		return fail("on_block_status", fmt.Sprintf("must be a 4xx/5xx status code (got %d)", onBlock))
	}

	onStepUp := cfg.OnStepUpStatus
	if onStepUp == 0 {
		onStepUp = defaults.OnStepUpStatus
	}
	if onStepUp < 400 || onStepUp > 599 {
		return fail("on_step_up_status", fmt.Sprintf("must be a 4xx/5xx status code (got %d)", onStepUp))
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody == 0 {
		maxBody = defaults.MaxBodyBytes
	}
	if maxBody < 0 || maxBody > MaxAllowedBodyBytes {
		return fail("max_body_bytes", fmt.Sprintf("must be between 1 and %d bytes (got %d)", MaxAllowedBodyBytes, maxBody))
	}

	segs, hasParam, canonicalPath, paramSet, err := parsePattern(pattern)
	if err != nil {
		return fail("match", err.Error())
	}

	routeID := strings.TrimSpace(cfg.ID)
	if routeID == "" {
		routeID = deriveRouteID(method, pattern)
	} else if !isValidSlug(routeID) {
		return fail("id", fmt.Sprintf("invalid route id %q (allowed: [a-zA-Z0-9._-])", cfg.ID))
	}

	fields := make(map[TargetField]FieldSpec, len(cfg.Fields))
	rawFields := make(map[string]string, len(cfg.Fields))
	var needsBody, needsHeaders, needsQuery, needsParams bool

	for rawTarget, expr := range cfg.Fields {
		target := TargetField(strings.TrimSpace(rawTarget))
		if !target.IsValid() {
			return fail("fields."+rawTarget, fmt.Sprintf("unsupported target field %q", rawTarget))
		}
		spec, err := parseFieldExpr(expr)
		if err != nil {
			return fail("fields."+rawTarget, err.Error())
		}
		switch spec.Source {
		case SourceBody:
			needsBody = true
		case SourceHeaders:
			needsHeaders = true
		case SourceQuery:
			needsQuery = true
		case SourceParams:
			if !paramSet[spec.Path[0]] {
				return fail("fields."+rawTarget, fmt.Sprintf("references unknown path param %q", spec.Path[0]))
			}
			needsParams = true
		}
		fields[target] = spec
		rawFields[string(target)] = spec.Raw
	}

	reqSet := make(map[TargetField]struct{}, len(cfg.RequiredFields))
	reqList := make([]TargetField, 0, len(cfg.RequiredFields))
	for _, rawReq := range cfg.RequiredFields {
		tf := TargetField(strings.TrimSpace(rawReq))
		if !tf.IsValid() {
			return fail("required_fields", fmt.Sprintf("unsupported target field %q", rawReq))
		}
		// account_id and ip_subnet may be populated via RawInput fallbacks; all other
		// required fields must have an explicit source mapping in fields:.
		if _, mapped := fields[tf]; !mapped && tf != FieldAccountID && tf != FieldIPSubnet {
			return fail("required_fields", fmt.Sprintf("required field %q is not mapped in fields", tf))
		}
		if _, dup := reqSet[tf]; !dup {
			reqSet[tf] = struct{}{}
			reqList = append(reqList, tf)
		}
	}
	slices.Sort(reqList)

	tags := normalizeTags(cfg.Tags)

	cr := &CompiledRoute{
		ID:             routeID,
		Method:         method,
		Pattern:        pattern,
		EventState:     eventState,
		Mode:           routeMode,
		EstCostMinor:   cfg.EstCostMinor,
		Currency:       currency,
		OnBlockStatus:  onBlock,
		OnStepUpStatus: onStepUp,
		MaxBodyBytes:   maxBody,
		NeedsBody:      needsBody,
		NeedsHeaders:   needsHeaders,
		NeedsQuery:     needsQuery,
		NeedsParams:    needsParams,
		fields:         fields,
		rawFields:      rawFields,
		requiredFields: reqList,
		requiredSet:    reqSet,
		tags:           tags,
		segments:       segs,
		hasParam:       hasParam,
	}

	return cr, method + " " + canonicalPath, nil
}

func parseMatch(raw string) (string, string, error) {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) != 2 {
		return "", "", fmt.Errorf("match must be '<METHOD> <PATH>', got %q", raw)
	}
	method := strings.ToUpper(parts[0])
	if !allowedMethods[method] {
		return "", "", fmt.Errorf("unsupported HTTP method %q", method)
	}
	p := parts[1]
	if !strings.HasPrefix(p, "/") {
		return "", "", fmt.Errorf("path must start with '/', got %q", p)
	}
	if strings.ContainsAny(p, "?#") {
		return "", "", fmt.Errorf("path must not contain query or fragment: %q", p)
	}
	if strings.Contains(p, "//") {
		return "", "", fmt.Errorf("path must not contain empty '//' segments: %q", p)
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return method, p, nil
}

func parsePattern(pattern string) ([]pathSegment, bool, string, map[string]bool, error) {
	rawSegs := splitPath(pattern)
	segs := make([]pathSegment, 0, len(rawSegs))
	canonical := make([]string, 0, len(rawSegs))
	paramSet := make(map[string]bool)
	hasParam := false

	for _, s := range rawSegs {
		if s == "" || s == "." || s == ".." {
			return nil, false, "", nil, fmt.Errorf("invalid segment %q in path %q", s, pattern)
		}
		if name, ok := extractParamName(s); ok {
			if !isValidParamName(name) {
				return nil, false, "", nil, fmt.Errorf("invalid parameter name %q in %q", name, pattern)
			}
			if paramSet[name] {
				return nil, false, "", nil, fmt.Errorf("duplicate path parameter %q in %q", name, pattern)
			}
			paramSet[name] = true
			hasParam = true
			segs = append(segs, pathSegment{param: name, isParam: true})
			canonical = append(canonical, "*")
		} else {
			if strings.ContainsAny(s, ":{}") {
				return nil, false, "", nil, fmt.Errorf("malformed parameter syntax in segment %q of %q", s, pattern)
			}
			segs = append(segs, pathSegment{literal: s})
			canonical = append(canonical, s)
		}
	}

	return segs, hasParam, "/" + strings.Join(canonical, "/"), paramSet, nil
}

func extractParamName(seg string) (string, bool) {
	if strings.HasPrefix(seg, ":") {
		return strings.TrimPrefix(seg, ":"), true
	}
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
		return seg[1 : len(seg)-1], true
	}
	return "", false
}

func parseFieldExpr(raw string) (FieldSpec, error) {
	expr := strings.TrimSpace(raw)
	prefix, rest, ok := strings.Cut(expr, ".")
	if !ok || rest == "" {
		return FieldSpec{}, fmt.Errorf("mapping %q must be '<source>.<path>'", raw)
	}
	if strings.ContainsAny(rest, " \t\r\n") {
		return FieldSpec{}, fmt.Errorf("mapping %q must not contain whitespace", raw)
	}

	src := FieldSource(strings.ToLower(prefix))
	if !src.IsValid() {
		return FieldSpec{}, fmt.Errorf("unsupported source %q (expected body, headers, query, or params)", prefix)
	}

	switch src {
	case SourceBody:
		parts := strings.Split(rest, ".")
		if len(parts) > maxBodyFieldDepth {
			return FieldSpec{}, fmt.Errorf("body path %q exceeds max nesting depth (%d)", raw, maxBodyFieldDepth)
		}
		for _, p := range parts {
			if p == "" {
				return FieldSpec{}, fmt.Errorf("invalid empty segment in %q", raw)
			}
		}
		return FieldSpec{Source: src, Path: parts, Raw: expr}, nil
	case SourceHeaders:
		// Canonicalize once so extract.go can look up http.Header directly with zero allocations.
		canonical := http.CanonicalHeaderKey(rest)
		return FieldSpec{Source: src, Path: []string{canonical}, Raw: "headers." + strings.ToLower(rest)}, nil
	case SourceQuery, SourceParams:
		if strings.Contains(rest, ".") {
			return FieldSpec{}, fmt.Errorf("%s mapping %q cannot contain nested dots", src, raw)
		}
		return FieldSpec{Source: src, Path: []string{rest}, Raw: expr}, nil
	default:
		return FieldSpec{}, fmt.Errorf("unsupported source %q", prefix)
	}
}

func buildManifest(mode Mode, defaults RouteDefaults, routes []*CompiledRoute) (Manifest, string, []byte, error) {
	mRoutes := make([]ManifestRoute, 0, len(routes))
	for _, r := range routes {
		reqStrings := make([]string, len(r.requiredFields))
		for i, rf := range r.requiredFields {
			reqStrings[i] = string(rf)
		}
		mRoutes = append(mRoutes, ManifestRoute{
			ID:             r.ID,
			Method:         r.Method,
			Path:           r.Pattern,
			EventState:     r.EventState,
			Mode:           r.Mode,
			EstCostMinor:   r.EstCostMinor,
			Currency:       r.Currency,
			OnBlockStatus:  r.OnBlockStatus,
			OnStepUpStatus: r.OnStepUpStatus,
			MaxBodyBytes:   r.MaxBodyBytes,
			RequiredFields: reqStrings,
			Tags:           slices.Clone(r.tags),
			Fields:         r.RawFieldsCopy(),
		})
	}

	// Deterministic sort ensures stable checksums and ETags across restarts and nodes.
	sort.Slice(mRoutes, func(i, j int) bool {
		if mRoutes[i].Path != mRoutes[j].Path {
			return mRoutes[i].Path < mRoutes[j].Path
		}
		return mRoutes[i].Method < mRoutes[j].Method
	})

	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%d|%d\n",
		ManifestSchemaVersion, mode, defaults.MiddlewareTimeoutMs, defaults.MaxBodyBytes)
	for _, mr := range mRoutes {
		fmt.Fprintf(h, "%s|%s|%s|%s|%s|%d|%s|%d|%d|%d|%s|%s\n",
			mr.ID, mr.Method, mr.Path, mr.EventState, mr.Mode,
			mr.EstCostMinor, mr.Currency, mr.OnBlockStatus, mr.OnStepUpStatus, mr.MaxBodyBytes,
			strings.Join(mr.RequiredFields, ","), strings.Join(mr.Tags, ","))

		keys := make([]string, 0, len(mr.Fields))
		for k := range mr.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(h, "  %s=%s\n", k, mr.Fields[k])
		}
	}

	checksum := hex.EncodeToString(h.Sum(nil))[:16]
	manifest := Manifest{
		SchemaVersion:       ManifestSchemaVersion,
		Mode:                mode,
		Checksum:            checksum,
		GeneratedAt:         time.Now().UTC(),
		RouteCount:          len(mRoutes),
		DefaultTimeoutMs:    defaults.MiddlewareTimeoutMs,
		DefaultMaxBodyBytes: defaults.MaxBodyBytes,
		Routes:              mRoutes,
	}

	payload, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, "", nil, fmt.Errorf("routes: marshal manifest: %w", err)
	}

	return manifest, fmt.Sprintf(`"%s"`, checksum), payload, nil
}

func cloneManifest(m Manifest) Manifest {
	cp := m
	cp.Routes = make([]ManifestRoute, len(m.Routes))
	for i, r := range m.Routes {
		rc := r
		rc.RequiredFields = slices.Clone(r.RequiredFields)
		rc.Tags = slices.Clone(r.Tags)
		if r.Fields != nil {
			rc.Fields = make(map[string]string, len(r.Fields))
			for k, v := range r.Fields {
				rc.Fields[k] = v
			}
		}
		cp.Routes[i] = rc
	}
	return cp
}

// cleanRuntimePath strips query/fragment components and normalizes '//', '.', and '..'
// segments via path.Clean so traversal tricks cannot bypass guarded routes.
func cleanRuntimePath(rawPath string) string {
	p := rawPath
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if len(cleaned) > 1 {
		cleaned = strings.TrimRight(cleaned, "/")
	}
	return cleaned
}

func splitPath(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func countLiteralSegments(segs []pathSegment) int {
	n := 0
	for _, s := range segs {
		if !s.isParam {
			n++
		}
	}
	return n
}

func deriveRouteID(method, pattern string) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(method))
	if pattern == "/" {
		b.WriteString("_root")
		return b.String()
	}
	lastUnderscore := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastUnderscore = false
		} else if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
			lastUnderscore = false
		} else if !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.TrimRight(b.String(), "_")
}

func normalizeTags(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		clean := strings.ToLower(strings.TrimSpace(t))
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; !dup {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func isValidSlug(s string) bool {
	if len(s) == 0 || len(s) > maxSlugLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isValidParamName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isValidISO4217(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}
