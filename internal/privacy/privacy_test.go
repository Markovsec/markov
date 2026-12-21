package privacy

import (
	"strings"
	"testing"

	"github.com/Markovsec/markov/pkg/markov"
)

func TestNormalizeNGPhone(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"0803 123 4567", "+2348031234567"},
		{"+234-803-123-4567", "+2348031234567"},
		{"+234 0803 123 4567", "+2348031234567"},
		{"0023408031234567", "+2348031234567"},
		{"2348031234567", "+2348031234567"},
		{"8031234567", "+2348031234567"},
		{"0000000000", ""},
		{"12345", ""},
	}
	for _, tc := range tests {
		if got := NormalizeNGPhone(tc.in); got != tc.want {
			t.Errorf("NormalizeNGPhone(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeEmail_AntiFarming(t *testing.T) {
	a := NormalizeEmail("G.o.d.w.i.n+promo1@googlemail.com.")
	b := NormalizeEmail("Abdul@gmail.com")
	if a != b || a != "Abdul@gmail.com" {
		t.Fatalf("expected canonical gmail match, got %q vs %q", a, b)
	}
	if got := NormalizeEmail("bad email@gmail.com"); got != "" {
		t.Fatalf("expected empty string for internal whitespace, got %q", got)
	}
	if got := NormalizeEmail("user@localhost"); got != "" {
		t.Fatalf("expected empty string for domain without dot, got %q", got)
	}
}

func TestNormalizeIPSubnet_CGNATAndSafety(t *testing.T) {
	if got := NormalizeIPSubnet("102.89.23.145:54321, 10.0.0.1"); got != "102.89.23.0/24" {
		t.Fatalf("expected 102.89.23.0/24, got %q", got)
	}
	if got := NormalizeIPSubnet("2001:db8:abcd:0012::1"); got != "2001:db8:abcd::/48" {
		t.Fatalf("expected 2001:db8:abcd::/48, got %q", got)
	}
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "::1", "::"} {
		if got := NormalizeIPSubnet(bad); got != "" {
			t.Fatalf("expected empty subnet for %q, got %q", bad, got)
		}
	}
}

func TestHasher_DomainSeparation(t *testing.T) {
	if _, err := NewHasher([]byte("short")); err != ErrWeakSalt {
		t.Fatalf("expected ErrWeakSalt for short salt, got %v", err)
	}

	h, err := NewHasher([]byte("markov-prod-salt-32-bytes-minimum"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := &markov.Request{
		Phone:               "+23408031234567",
		Email:               "g.odwin+test@gmail.com.",
		NIN:                 "12345678901",
		BVN:                 "12345678901", // Same 11 digits as NIN
		DestinationAccount:  "0123456789",
		DestinationBankCode: "058",
		IPSubnet:            "102.89.23.14",
	}

	tok := h.TokenizeRequest(req)
	if tok.NINHash == "" || tok.BVNHash == "" {
		t.Fatal("expected non-empty NIN and BVN hashes")
	}
	if tok.NINHash == tok.BVNHash {
		t.Fatal("domain separation failed: identical NIN and BVN produced the same hash")
	}
	if tok.DestAccountHash == "" || tok.IPSubnet != "102.89.23.0/24" {
		t.Fatalf("unexpected tokenization result: %+v", tok)
	}
	if len(tok.ThreatLookupHashes()) != 5 {
		t.Fatalf("expected 5 lookup hashes, got %d", len(tok.ThreatLookupHashes()))
	}
}

func TestScrubDecision(t *testing.T) {
	dec := &markov.Decision{
		Reasons: []string{"Blocked phone +234 803-123-4567 and email fraud@example.com"},
		Signals: []markov.Signal{
			{Code: "nin_hit", Description: "Matched NIN 12345678901"},
		},
	}
	ScrubDecision(dec)

	if strings.Contains(dec.Reasons[0], "803") || strings.Contains(dec.Reasons[0], "fraud@example.com") {
		t.Fatalf("PII leaked in Reasons: %s", dec.Reasons[0])
	}
	if strings.Contains(dec.Signals[0].Description, "12345678901") {
		t.Fatalf("PII leaked in Signal.Description: %s", dec.Signals[0].Description)
	}
}

func BenchmarkTokenizeRequest_Parallel(b *testing.B) {
	h, _ := NewHasher([]byte("markov-prod-salt-32-bytes-minimum"))
	req := &markov.Request{
		Phone:               "+234 0803 123 4567",
		Email:               "g.odwin+promo@googlemail.com.",
		NIN:                 "12345678901",
		BVN:                 "22345678901",
		DestinationAccount:  "0123456789",
		DestinationBankCode: "058",
		IPSubnet:            "102.89.23.145:54321",
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = h.TokenizeRequest(req)
		}
	})
}