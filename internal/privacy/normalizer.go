package privacy

import (
	"net"
	"net/netip"
	"strings"
)

const maxNormalizerInput = 256

// NormalizeNGPhone canonicalizes Nigerian phone numbers into strict E.164 format (+234XXXXXXXXXX).
// Handles 0803..., 234803..., +234 803-123-4567, +2340803... (trunk zero), 00234..., and 10-digit 803...
// Returns "" if the input is not a valid Nigerian subscriber number.
func NormalizeNGPhone(raw string) string {
	digits := NormalizeDigits(raw)
	if digits == "" {
		return ""
	}

	switch {
	case len(digits) == 16 && strings.HasPrefix(digits, "002340"):
		digits = digits[6:]
	case len(digits) == 15 && strings.HasPrefix(digits, "00234"):
		digits = digits[5:]
	case len(digits) == 14 && strings.HasPrefix(digits, "2340"):
		digits = digits[4:]
	case len(digits) == 13 && strings.HasPrefix(digits, "234"):
		digits = digits[3:]
	case len(digits) == 11 && strings.HasPrefix(digits, "0"):
		digits = digits[1:]
	case len(digits) == 10:
		// Already 10-digit local subscriber number (e.g., 8031234567)
	default:
		return ""
	}

	if len(digits) != 10 {
		return ""
	}

	// Reject junk numbers (e.g., 0000000000): valid Nigerian mobile prefixes start with 7, 8, 9
	// and fixed landlines start with 1 or 2.
	switch digits[0] {
	case '7', '8', '9', '1', '2':
		return "+234" + digits
	default:
		return ""
	}
}

// NormalizeEmail canonicalizes email addresses to defeat bonus/KYC farming tricks:
// lowercases, rejects internal whitespace, strips trailing DNS root dots, strips '+tag'
// sub-addressing, and removes dots in Gmail/Googlemail local parts.
func NormalizeEmail(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(clampASCII(raw, maxNormalizerInput)))
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return ""
	}

	at := strings.LastIndexByte(raw, '@')
	if at <= 0 || at >= len(raw)-1 {
		return ""
	}

	local := raw[:at]
	domain := strings.TrimRight(raw[at+1:], ".")
	if domain == "" || !strings.ContainsRune(domain, '.') {
		return ""
	}

	// Strip '+tag' sub-addressing
	if plus := strings.IndexByte(local, '+'); plus > 0 {
		local = local[:plus]
	}

	// Canonicalize googlemail.com -> gmail.com and strip dots in Gmail local parts
	if domain == "googlemail.com" {
		domain = "gmail.com"
	}
	if domain == "gmail.com" {
		local = strings.ReplaceAll(local, ".", "")
	}

	if local == "" {
		return ""
	}
	return local + "@" + domain
}

// NormalizeDigits strips all non-ASCII-digit characters (used for NIN, BVN, NUBAN).
func NormalizeDigits(raw string) string {
	raw = clampASCII(strings.TrimSpace(raw), maxNormalizerInput)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] >= '0' && raw[i] <= '9' {
			b.WriteByte(raw[i])
		}
	}
	return b.String()
}

// NormalizeIPSubnet extracts a CGNAT-safe /24 prefix for IPv4 or /48 prefix for IPv6.
// Accepts raw IPs, host:port pairs, or comma-separated X-Forwarded-For headers.
// Rejects unspecified (0.0.0.0, ::) and loopback (127.0.0.1, ::1) addresses so misconfigured
// proxies cannot poison shared CGNAT buckets.
func NormalizeIPSubnet(raw string) string {
	raw = strings.TrimSpace(clampASCII(raw, maxNormalizerInput))
	if raw == "" {
		return ""
	}

	// Take the leftmost client IP if X-Forwarded-For contains a chain.
	if comma := strings.IndexByte(raw, ','); comma > 0 {
		raw = strings.TrimSpace(raw[:comma])
	}

	// Strip port if present (e.g., "102.89.23.14:54321" or "[2001:db8::1]:443").
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}

	// If already a CIDR prefix, parse and normalize it.
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return maskSubnet(pfx.Addr().Unmap().WithZone(""))
	}

	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	return maskSubnet(addr.Unmap().WithZone(""))
}

func maskSubnet(addr netip.Addr) string {
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() {
		return ""
	}
	if addr.Is4() {
		pfx, err := addr.Prefix(24)
		if err != nil {
			return ""
		}
		return pfx.Masked().String()
	}
	if addr.Is6() {
		pfx, err := addr.Prefix(48)
		if err != nil {
			return ""
		}
		return pfx.Masked().String()
	}
	return ""
}

func clampASCII(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
