package routes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxScalarFieldBytes = 1024

// Extract matches RawInput against the active Registry snapshot and maps only
// the route's configured fields into an EvaluateRequest.
// Returns (nil, nil, false, nil) when the route is not guarded.
func (r *Registry) Extract(input RawInput) (*EvaluateRequest, *CompiledRoute, bool, error) {
	route, params, ok := r.Match(input.Method, input.Path)
	if !ok {
		return nil, nil, false, nil
	}
	req, err := route.extractWithPrivacy(input, params, r.privacy())
	if err != nil {
		return nil, route, true, err
	}
	return req, route, true, nil
}

// Extract maps RawInput into an EvaluateRequest using default IP truncation
// settings (/24 for IPv4, /48 for IPv6).
func (cr *CompiledRoute) Extract(input RawInput, pathParams map[string]string) (*EvaluateRequest, error) {
	return cr.extractWithPrivacy(input, pathParams, privacySettings{
		ipv4Bits: DefaultIPv4TruncateBits,
		ipv6Bits: DefaultIPv6TruncateBits,
	})
}

func (cr *CompiledRoute) extractWithPrivacy(
	input RawInput,
	pathParams map[string]string,
	priv privacySettings,
) (*EvaluateRequest, error) {
	ts := input.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	req := &EvaluateRequest{
		RequestID:    strings.TrimSpace(input.RequestID),
		TenantID:     strings.TrimSpace(input.TenantID),
		RouteID:      cr.ID,
		Route:        cr.Pattern,
		Method:       cr.Method,
		EventState:   cr.EventState,
		EstCostMinor: cr.EstCostMinor,
		Currency:     cr.Currency,
		Timestamp:    ts,
	}

	// Lazily decode the JSON body only when at least one route field reads body.*
	var body map[string]any
	if cr.NeedsBody {
		var err error
		body, err = cr.decodeBody(input.BodyMap, input.BodyBytes)
		if err != nil {
			return nil, err
		}
	}

	// Lazily parse query params from RawInput.Path if the caller didn't pre-populate Query.
	query := input.Query
	if cr.NeedsQuery && query == nil {
		if _, rawQuery, ok := strings.Cut(input.Path, "?"); ok && rawQuery != "" {
			if qOnly, _, hasFrag := strings.Cut(rawQuery, "#"); hasFrag {
				rawQuery = qOnly
			}
			if parsed, err := url.ParseQuery(rawQuery); err == nil {
				query = parsed
			}
		}
	}

	var populated map[TargetField]bool
	if len(cr.requiredFields) > 0 {
		populated = make(map[TargetField]bool, len(cr.fields))
	}

	for target, spec := range cr.fields {
		rawVal, found := lookupField(spec, body, input.Headers, query, pathParams)
		if !found || rawVal == nil {
			continue
		}
		assigned, err := cr.assignField(req, target, rawVal)
		if err != nil {
			return nil, err
		}
		if assigned && populated != nil {
			populated[target] = true
		}
	}

	// Apply safe fallbacks without overwriting explicitly mapped values.
	if req.AccountID == "" && input.FallbackAccountID != "" {
		fb := strings.TrimSpace(input.FallbackAccountID)
		if fb != "" {
			if err := validateScalarString(fb); err != nil {
				return nil, &ExtractionError{
					RouteID: cr.ID,
					Method:  cr.Method,
					Pattern: cr.Pattern,
					Field:   FieldAccountID,
					Reason:  err.Error(),
					Err:     ErrInvalidFieldValue,
				}
			}
			req.AccountID = fb
			if populated != nil {
				populated[FieldAccountID] = true
			}
		}
	}

	// Normalize or derive zero-PII IP subnet.
	if req.IPSubnet != "" {
		req.IPSubnet = truncateIPOrPrefix(req.IPSubnet, priv)
		if populated != nil && req.IPSubnet == "" {
			populated[FieldIPSubnet] = false
		}
	} else {
		rawIP := resolveClientIP(input.ClientIP, input.Headers, priv)
		if rawIP != "" {
			req.IPSubnet = truncateAddr(rawIP, priv)
			if populated != nil && req.IPSubnet != "" {
				populated[FieldIPSubnet] = true
			}
		}
	}

	// Enforce required_fields after mappings and fallbacks have run.
	for _, reqField := range cr.requiredFields {
		if !isFieldPopulated(req, reqField, populated) {
			return nil, &ExtractionError{
				RouteID: cr.ID,
				Method:  cr.Method,
				Pattern: cr.Pattern,
				Field:   reqField,
				Reason:  "required field is missing or empty",
				Err:     ErrMissingRequiredField,
			}
		}
	}

	return req, nil
}

func (cr *CompiledRoute) decodeBody(preDecoded map[string]any, raw []byte) (map[string]any, error) {
	if preDecoded != nil {
		return preDecoded, nil
	}
	if cr.MaxBodyBytes > 0 && int64(len(raw)) > cr.MaxBodyBytes {
		return nil, &ExtractionError{
			RouteID: cr.ID,
			Method:  cr.Method,
			Pattern: cr.Pattern,
			Reason:  fmt.Sprintf("body size %d exceeds max_body_bytes (%d)", len(raw), cr.MaxBodyBytes),
			Err:     ErrBodyTooLarge,
		}
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber() // Preserves exact int64 precision for minor-unit financial amounts.

	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, &ExtractionError{
			RouteID: cr.ID,
			Method:  cr.Method,
			Pattern: cr.Pattern,
			Reason:  "request body must be a valid JSON object",
			Err:     ErrInvalidBody,
		}
	}

	// Reject trailing tokens to prevent multi-document JSON smuggling.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &ExtractionError{
			RouteID: cr.ID,
			Method:  cr.Method,
			Pattern: cr.Pattern,
			Reason:  "request body contains unexpected trailing JSON data",
			Err:     ErrInvalidBody,
		}
	}

	return out, nil
}

func lookupField(
	spec FieldSpec,
	body map[string]any,
	headers http.Header,
	query url.Values,
	params map[string]string,
) (any, bool) {
	switch spec.Source {
	case SourceBody:
		return walkMap(body, spec.Path)
	case SourceHeaders:
		if headers == nil {
			return nil, false
		}
		// spec.Path[0] is pre-canonicalized in registry.go for zero-alloc lookup.
		vals := headers[spec.Path[0]]
		if len(vals) == 0 {
			return nil, false
		}
		if len(vals) == 1 {
			return vals[0], true
		}
		return strings.Join(vals, ", "), true
	case SourceQuery:
		if query == nil {
			return nil, false
		}
		vals, ok := query[spec.Path[0]]
		if !ok || len(vals) == 0 {
			return nil, false
		}
		return vals[0], true
	case SourceParams:
		if params == nil {
			return nil, false
		}
		v, ok := params[spec.Path[0]]
		return v, ok
	default:
		return nil, false
	}
}

func walkMap(root map[string]any, path []string) (any, bool) {
	if root == nil || len(path) == 0 {
		return nil, false
	}
	var current any = root
	for _, key := range path {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		val, exists := m[key]
		if !exists {
			return nil, false
		}
		current = val
	}
	return current, true
}

func (cr *CompiledRoute) assignField(req *EvaluateRequest, target TargetField, val any) (bool, error) {
	fail := func(reason string) (bool, error) {
		return false, &ExtractionError{
			RouteID: cr.ID,
			Method:  cr.Method,
			Pattern: cr.Pattern,
			Field:   target,
			Reason:  reason,
			Err:     ErrInvalidFieldValue,
		}
	}

	if target.IsInt64() {
		n, err := toNonNegativeInt64(val)
		if err != nil {
			return fail(err.Error())
		}
		switch target {
		case FieldAmountMinor:
			req.AmountMinor = n
		case FieldEstCostMinor:
			req.EstCostMinor = n
		}
		return true, nil
	}

	s, err := toString(val)
	if err != nil {
		return fail(err.Error())
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return false, nil
	}
	if err := validateScalarString(s); err != nil {
		return fail(err.Error())
	}

	switch target {
	case FieldRequestID:
		req.RequestID = s
	case FieldTenantID:
		req.TenantID = s
	case FieldAccountID:
		req.AccountID = s
	case FieldCurrency:
		upper := strings.ToUpper(s)
		if !isValidISO4217(upper) {
			return fail("currency must be a 3-letter ISO 4217 code")
		}
		req.Currency = upper
	case FieldEmail:
		req.Email = s
	case FieldPhone:
		req.Phone = s
	case FieldBVN:
		req.BVN = s
	case FieldNIN:
		req.NIN = s
	case FieldMediaHash:
		req.MediaHash = s
	case FieldDeclaredName:
		req.DeclaredName = s
	case FieldAccountName:
		req.AccountName = s
	case FieldDestinationAccount:
		req.DestinationAccount = s
	case FieldDestinationBankCode:
		req.DestinationBankCode = s
	case FieldDeviceHash:
		req.DeviceHash = s
	case FieldIPSubnet:
		req.IPSubnet = s
	case FieldReferralCode:
		req.ReferralCode = s
	case FieldIdempotencyKey:
		req.IdempotencyKey = s
	default:
		return fail("unsupported target field")
	}
	return true, nil
}

func isFieldPopulated(req *EvaluateRequest, target TargetField, populated map[TargetField]bool) bool {
	if target.IsInt64() {
		if target == FieldEstCostMinor && req.EstCostMinor > 0 {
			return true
		}
		return populated[target]
	}
	switch target {
	case FieldRequestID:
		return req.RequestID != ""
	case FieldTenantID:
		return req.TenantID != ""
	case FieldAccountID:
		return req.AccountID != ""
	case FieldCurrency:
		return req.Currency != ""
	case FieldEmail:
		return req.Email != ""
	case FieldPhone:
		return req.Phone != ""
	case FieldBVN:
		return req.BVN != ""
	case FieldNIN:
		return req.NIN != ""
	case FieldMediaHash:
		return req.MediaHash != ""
	case FieldDeclaredName:
		return req.DeclaredName != ""
	case FieldAccountName:
		return req.AccountName != ""
	case FieldDestinationAccount:
		return req.DestinationAccount != ""
	case FieldDestinationBankCode:
		return req.DestinationBankCode != ""
	case FieldDeviceHash:
		return req.DeviceHash != ""
	case FieldIPSubnet:
		return req.IPSubnet != ""
	case FieldReferralCode:
		return req.ReferralCode != ""
	default:
		return populated[target]
	}
}

func toString(val any) (string, error) {
	switch v := val.(type) {
	case string:
		return v, nil
	case json.Number:
		return v.String(), nil
	case int:
		return strconv.Itoa(v), nil
	case int8:
		return strconv.FormatInt(int64(v), 10), nil
	case int16:
		return strconv.FormatInt(int64(v), 10), nil
	case int32:
		return strconv.FormatInt(int64(v), 10), nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	case uint:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint8:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint16:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint32:
		return strconv.FormatUint(uint64(v), 10), nil
	case uint64:
		return strconv.FormatUint(v, 10), nil
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return "", fmt.Errorf("non-finite numeric value")
		}
		return strconv.FormatFloat(f, 'f', -1, 32), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", fmt.Errorf("non-finite numeric value")
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case bool:
		return strconv.FormatBool(v), nil
	default:
		return "", fmt.Errorf("expected scalar string value, got %T", val)
	}
}

func toNonNegativeInt64(val any) (int64, error) {
	var n int64
	switch v := val.(type) {
	case int64:
		n = v
	case int:
		n = int64(v)
	case int8:
		n = int64(v)
	case int16:
		n = int64(v)
	case int32:
		n = int64(v)
	case uint:
		if uint64(v) > math.MaxInt64 {
			return 0, fmt.Errorf("integer minor unit overflows int64")
		}
		n = int64(v)
	case uint8:
		n = int64(v)
	case uint16:
		n = int64(v)
	case uint32:
		n = int64(v)
	case uint64:
		if v > math.MaxInt64 {
			return 0, fmt.Errorf("integer minor unit overflows int64")
		}
		n = int64(v)
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			return 0, fmt.Errorf("expected whole integer minor unit")
		}
		n = i
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("expected whole integer minor unit")
		}
		n = i
	case float32:
		return floatToNonNegativeInt64(float64(v))
	case float64:
		return floatToNonNegativeInt64(v)
	default:
		return 0, fmt.Errorf("expected whole integer minor unit, got %T", val)
	}

	if n < 0 {
		return 0, fmt.Errorf("minor unit cannot be negative")
	}
	return n, nil
}

func floatToNonNegativeInt64(v float64) (int64, error) {
	const maxExactInt64Float = 9223372036854775808.0 // 2^63
	if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
		return 0, fmt.Errorf("expected whole integer minor unit")
	}
	if v < 0 {
		return 0, fmt.Errorf("minor unit cannot be negative")
	}
	if v >= maxExactInt64Float {
		return 0, fmt.Errorf("integer minor unit overflows int64")
	}
	return int64(v), nil
}

func validateScalarString(s string) error {
	if len(s) > maxScalarFieldBytes {
		return fmt.Errorf("value exceeds maximum allowed length (%d bytes)", maxScalarFieldBytes)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\t' || c == 0x7f {
			return fmt.Errorf("value contains disallowed control characters")
		}
	}
	return nil
}

// TruncateIPToSubnet converts a raw IP or X-Forwarded-For chain into a zero-PII
// subnet string using Markov's default prefix lengths (/24 IPv4, /48 IPv6).
func TruncateIPToSubnet(rawIP string) string {
	return truncateIPOrPrefix(rawIP, privacySettings{
		ipv4Bits: DefaultIPv4TruncateBits,
		ipv6Bits: DefaultIPv6TruncateBits,
	})
}

func resolveClientIP(explicit string, headers http.Header, priv privacySettings) string {
	if strings.TrimSpace(explicit) != "" {
		if ip := selectIPFromChain(explicit, priv.trustedProxies); ip != "" {
			return ip
		}
	}
	if headers == nil {
		return ""
	}
	// Cloudflare / CDN single-client headers take precedence when present.
	for _, key := range []string{"Cf-Connecting-Ip", "True-Client-Ip"} {
		if vals := headers[key]; len(vals) > 0 {
			if ip := selectIPFromChain(vals[0], priv.trustedProxies); ip != "" {
				return ip
			}
		}
	}
	if vals := headers["X-Forwarded-For"]; len(vals) > 0 {
		chain := vals[0]
		if len(vals) > 1 {
			chain = strings.Join(vals, ", ")
		}
		if ip := selectIPFromChain(chain, priv.trustedProxies); ip != "" {
			return ip
		}
	}
	if vals := headers["X-Real-Ip"]; len(vals) > 0 {
		if ip := selectIPFromChain(vals[0], priv.trustedProxies); ip != "" {
			return ip
		}
	}
	return ""
}

func selectIPFromChain(raw string, trusted []netip.Prefix) string {
	parts := strings.Split(raw, ",")
	addrs := make([]netip.Addr, 0, len(parts))
	for _, part := range parts {
		if addr, ok := parseSingleIP(part); ok {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		return ""
	}
	// When trusted proxies are configured, walk right-to-left to stop XFF spoofing
	// by picking the first hop outside the trusted proxy CIDRs.
	if len(trusted) > 0 {
		for i := len(addrs) - 1; i >= 0; i-- {
			if !isTrustedProxy(addrs[i], trusted) {
				return addrs[i].String()
			}
		}
	}
	return addrs[0].String()
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, pfx := range trusted {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func truncateIPOrPrefix(raw string, priv privacySettings) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// If the caller supplied a CIDR directly, clamp its prefix length to at most
	// the configured privacy bits so a /32 or /128 never bypasses truncation.
	if strings.Contains(s, "/") && !strings.Contains(s, ",") {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			origAddr := pfx.Addr()
			bits := pfx.Bits()
			if origAddr.Is4In6() {
				origAddr = origAddr.Unmap()
				bits -= 96
				if bits < 0 {
					bits = 0
				}
			}
			maxBits := priv.ipv6Bits
			if origAddr.Is4() {
				maxBits = priv.ipv4Bits
			}
			if bits > maxBits {
				bits = maxBits
			}
			return netip.PrefixFrom(origAddr, bits).Masked().String()
		}
	}

	selected := selectIPFromChain(s, priv.trustedProxies)
	if selected == "" {
		return ""
	}
	return truncateAddr(selected, priv)
}

func truncateAddr(ipStr string, priv privacySettings) string {
	addr, ok := parseSingleIP(ipStr)
	if !ok {
		return ""
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, priv.ipv4Bits).Masked().String()
	}
	return netip.PrefixFrom(addr, priv.ipv6Bits).Masked().String()
}

func parseSingleIP(raw string) (netip.Addr, bool) {
	ip := strings.TrimSpace(raw)
	if ip == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(ip); err == nil {
		return ap.Addr().Unmap(), true
	}
	// Strip surrounding brackets on bare IPv6 literals like "[2001:db8::1]".
	if strings.HasPrefix(ip, "[") && strings.HasSuffix(ip, "]") {
		ip = ip[1 : len(ip)-1]
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
