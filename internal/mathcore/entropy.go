package mathcore

import (
	"math"
	"strings"
)

// ShannonEntropy computes the information entropy H(X) in bits per character.
// High entropy (> 3.6 bits on short handles) flags auto-generated bot emails or synthetic IDs.
// Uses a zero-allocation stack array for ASCII inputs and clamps length to prevent CPU DoS.
func ShannonEntropy(s string) float64 {
	s = clampRunes(strings.TrimSpace(s), maxIDRunes)
	if len(s) == 0 {
		return 0.0
	}

	var ascii [128]int
	var nonASCII map[rune]int
	total := 0

	for _, r := range s {
		if r < 128 {
			ascii[r]++
		} else {
			if nonASCII == nil {
				nonASCII = make(map[rune]int, 16)
			}
			nonASCII[r]++
		}
		total++
	}

	if total <= 1 {
		return 0.0
	}

	var entropy float64
	fTotal := float64(total)

	for _, c := range ascii {
		if c > 0 {
			p := float64(c) / fTotal
			entropy -= p * math.Log2(p)
		}
	}
	for _, c := range nonASCII {
		p := float64(c) / fTotal
		entropy -= p * math.Log2(p)
	}

	return entropy
}

// NormalizedEntropy returns Shannon entropy scaled to [0.0, 1.0] relative to the
// maximum possible entropy for a string of the same length (log2(N)).
// It is used to assess the randomness of identifiers, such as email local parts or usernames.
// High normalized entropy indicates a more random or complex string, while low values suggest predictability or simplicity.
// This randomness metric is useful for detecting auto-generated or synthetic identifiers, which may be indicative of fraudulent or bot activity.
// As AI agents gets better at generating human-like identifiers, normalized entropy will become a more important signal for distinguishing between legitimate and synthetic inputs.
// Using randomness metrics like normalized entropy helps to enhance the robustness of fraud detection systems by providing an additional layer of analysis beyond simple pattern matching or rule-based checks.
// Random and deterministic identifiers can be differentiated using normalized entropy, allowing for more accurate assessments of user behavior and potential fraud risk.
func NormalizedEntropy(s string) float64 {
	s = clampRunes(strings.TrimSpace(s), maxIDRunes)
	n := len([]rune(s))
	if n <= 1 {
		return 0.0
	}
	maxEntropy := math.Log2(float64(n))
	if maxEntropy == 0 {
		return 0.0
	}
	norm := ShannonEntropy(s) / maxEntropy
	if norm > 1.0 {
		return 1.0
	}
	return norm
}

// EmailLocalEntropy extracts the base local part before '@' (stripping '+' sub-addressing tags)
// and returns its Shannon entropy. Returns 0.0 for malformed addresses with an empty local part.
func EmailLocalEntropy(email string) float64 {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return 0.0
	}

	local := email
	if idx := strings.LastIndexByte(email, '@'); idx == 0 {
		return 0.0
	} else if idx > 0 {
		local = email[:idx]
	}

	// Strip Gmail/RFC '+' sub-addressing tag so legitimate aliases aren't over-scored.
	if plusIdx := strings.IndexByte(local, '+'); plusIdx > 0 {
		local = local[:plusIdx]
	}

	return ShannonEntropy(local)
}
