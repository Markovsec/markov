package privacy

import (
	"regexp"

	"github.com/Markovsec/markov/pkg/markov"
)

const scrubbedToken = "[REDACTED_PII]"

// Pre-compiled RE2 (linear-time, ReDoS-safe) defense-in-depth patterns for NDPR/CBN audit logs.
var (
	emailRegex = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
	// Matches Nigerian mobile numbers with or without spaces/hyphens and optional trunk zero
	ngPhoneRegex = regexp.MustCompile(`(?:\+?234[\s\-]?0?|0)[789][01]\d[\s\-]?\d{3}[\s\-]?\d{4}\b`)
	// Matches standalone 10-11 digit numeric IDs (NUBAN, NIN, BVN)
	idNumberRegex = regexp.MustCompile(`\b\d{10,11}\b`)
)

// ScrubText redacts emails, Nigerian phone numbers (raw or formatted), and 10-11 digit
// numeric IDs from arbitrary strings before they are written to audit logs or telemetry.
func ScrubText(s string) string {
	if s == "" {
		return ""
	}
	s = emailRegex.ReplaceAllString(s, scrubbedToken)
	s = ngPhoneRegex.ReplaceAllString(s, scrubbedToken)
	s = idNumberRegex.ReplaceAllString(s, scrubbedToken)
	return s
}

// ScrubDecision performs in-place defense-in-depth PII scrubbing on a Decision's
// human-readable fields before persistence to an AuditSink.
func ScrubDecision(dec *markov.Decision) {
	if dec == nil {
		return
	}
	for i := range dec.Reasons {
		dec.Reasons[i] = ScrubText(dec.Reasons[i])
	}
	for i := range dec.Signals {
		dec.Signals[i].Description = ScrubText(dec.Signals[i].Description)
	}
}
