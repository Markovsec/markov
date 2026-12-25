package mathcore

import (
	"math"
	"sort"
	"strings"
	"unicode"
)

const (
	maxNameRunes = 128 // Hard DoS ceiling for personal names
	maxIDRunes   = 256 // Hard DoS ceiling for emails, handles, and business names
)

// Package-level replacer: built once at init, 100% goroutine-safe, zero per-request allocation.
// Targets common Nigerian phonetic digraphs without over-folding distinct vowels (e.g. Bola vs Bala).
var phoneticReplacer = strings.NewReplacer(
	"ph", "f",
	"ck", "k",
	"wu", "u",
	"ou", "u",
	"oo", "u",
	"ee", "i",
	"ea", "i",
	"ei", "i",
	"ie", "i",
	"moh", "muh", // Mohammed / Muhammad
	"ebr", "ibr", // Ebrahim / Ibrahim
)

// Common Nigerian & West African honorifics stripped before name comparison.
var nigerianTitles = map[string]struct{}{
	"mr": {}, "mrs": {}, "ms": {}, "miss": {}, "dr": {}, "prof": {},
	"engr": {}, "barr": {}, "arc": {}, "hon": {}, "sen": {}, "chief": {},
	"alh": {}, "alhaji": {}, "alhaja": {}, "hajia": {}, "hajiya": {},
	"mallam": {}, "malam": {}, "pastor": {}, "rev": {}, "prince": {}, "princess": {},
}

// PhoneticFold normalizes Nigerian name spelling drift, converts separators (-, _, ., /)
// into spaces, strips honorific titles, and collapses consecutive duplicate letters.
func PhoneticFold(s string) string {
	s = clampRunes(strings.ToLower(strings.TrimSpace(s)), maxNameRunes)
	if s == "" {
		return ""
	}

	// Normalize separators to spaces so hyphenated names ("Adebayo-Ojo") tokenize cleanly.
	var sepBuf strings.Builder
	sepBuf.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			sepBuf.WriteRune(r)
		case unicode.IsSpace(r) || r == '-' || r == '_' || r == '.' || r == '/':
			sepBuf.WriteRune(' ')
		}
	}

	// Strip honorifics token-by-token before phonetic folding.
	rawFields := strings.Fields(sepBuf.String())
	if len(rawFields) == 0 {
		return ""
	}
	kept := rawFields[:0]
	for _, tok := range rawFields {
		if _, isTitle := nigerianTitles[tok]; !isTitle {
			kept = append(kept, tok)
		}
	}
	// Fallback: if the input consisted solely of title words, keep original tokens.
	if len(kept) == 0 {
		kept = rawFields
	}

	folded := phoneticReplacer.Replace(strings.Join(kept, " "))

	// Collapse consecutive duplicate characters.
	var out strings.Builder
	out.Grow(len(folded))
	var prev rune
	for _, r := range folded {
		if r != prev {
			out.WriteRune(r)
			prev = r
		}
	}
	return strings.TrimSpace(out.String())
}

// TokenSortedJaroWinkler applies phonetic folding, handles transposed surnames
// ("Daniel Abdul" vs "Abdul Daniel"), and supports middle-name subset matching
// ("Daniel Abdul Ojonimi" vs "Daniel Abdul") without false positives.
func TokenSortedJaroWinkler(a, b string) float64 {
	tokA := strings.Fields(PhoneticFold(a))
	tokB := strings.Fields(PhoneticFold(b))

	if len(tokA) == 0 && len(tokB) == 0 {
		return 1.0
	}
	if len(tokA) == 0 || len(tokB) == 0 {
		return 0.0
	}

	sort.Strings(tokA)
	sort.Strings(tokB)

	fullSim := JaroWinkler(strings.Join(tokA, " "), strings.Join(tokB, " "))

	// Middle-name subset check: if one name has extra tokens (e.g. 3-part NIN vs 2-part bank name)
	// and the shorter name has at least 2 tokens, greedily match each shorter token against the longer set.
	if len(tokA) != len(tokB) {
		shortToks, longToks := tokA, tokB
		if len(tokA) > len(tokB) {
			shortToks, longToks = tokB, tokA
		}
		if len(shortToks) >= 2 {
			subsetSim := tokenSubsetSimilarity(shortToks, longToks)
			if subsetSim > fullSim {
				return subsetSim
			}
		}
	}

	return fullSim
}

// tokenSubsetSimilarity computes the average best-match Jaro-Winkler score for each token
// in shortToks against distinct tokens in longToks.
func tokenSubsetSimilarity(shortToks, longToks []string) float64 {
	used := make([]bool, len(longToks))
	var sum float64
	for _, st := range shortToks {
		bestIdx := -1
		bestScore := -1.0
		for j, lt := range longToks {
			if used[j] {
				continue
			}
			if sc := JaroWinkler(st, lt); sc > bestScore {
				bestScore = sc
				bestIdx = j
			}
		}
		if bestIdx >= 0 {
			used[bestIdx] = true
			sum += bestScore
		}
	}
	return sum / float64(len(shortToks))
}

// JaroWinkler computes standard Jaro-Winkler similarity (p = 0.1, max prefix = 4)
// with a hard rune ceiling to prevent O(m*n) CPU exhaustion.
func JaroWinkler(a, b string) float64 {
	ra := []rune(clampRunes(a, maxNameRunes))
	rb := []rune(clampRunes(b, maxNameRunes))
	lenA, lenB := len(ra), len(rb)

	if lenA == 0 && lenB == 0 {
		return 1.0
	}
	if lenA == 0 || lenB == 0 {
		return 0.0
	}

	matchDist := maxInt(lenA, lenB)/2 - 1
	if matchDist < 0 {
		matchDist = 0
	}

	matchedA := make([]bool, lenA)
	matchedB := make([]bool, lenB)

	matches := 0
	for i := 0; i < lenA; i++ {
		start := maxInt(0, i-matchDist)
		end := minInt(i+matchDist+1, lenB)
		for j := start; j < end; j++ {
			if matchedB[j] || ra[i] != rb[j] {
				continue
			}
			matchedA[i] = true
			matchedB[j] = true
			matches++
			break
		}
	}
	if matches == 0 {
		return 0.0
	}

	transpositions := 0
	k := 0
	for i := 0; i < lenA; i++ {
		if !matchedA[i] {
			continue
		}
		for !matchedB[k] {
			k++
		}
		if ra[i] != rb[k] {
			transpositions++
		}
		k++
	}

	m := float64(matches)
	jaro := (m/float64(lenA) + m/float64(lenB) + (m-float64(transpositions)/2.0)/m) / 3.0

	prefix := 0
	maxPrefix := minInt(4, minInt(lenA, lenB))
	for i := 0; i < maxPrefix && ra[i] == rb[i]; i++ {
		prefix++
	}

	return jaro + float64(prefix)*0.1*(1.0-jaro)
}

// NormalizedLevenshtein returns similarity in [0.0, 1.0] where 1.0 is an exact match.
// Best suited for structured identifiers, email handles, and business names.
func NormalizedLevenshtein(a, b string) float64 {
	ra := []rune(clampRunes(strings.ToLower(strings.TrimSpace(a)), maxIDRunes))
	rb := []rune(clampRunes(strings.ToLower(strings.TrimSpace(b)), maxIDRunes))
	lenA, lenB := len(ra), len(rb)

	if lenA == 0 && lenB == 0 {
		return 1.0
	}
	maxLen := maxInt(lenA, lenB)
	if lenA == 0 || lenB == 0 {
		return 0.0
	}

	prev := make([]int, lenB+1)
	curr := make([]int, lenB+1)
	for j := 0; j <= lenB; j++ {
		prev[j] = j
	}

	for i := 1; i <= lenA; i++ {
		curr[0] = i
		for j := 1; j <= lenB; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			curr[j] = minInt(del, minInt(ins, sub))
		}
		prev, curr = curr, prev
	}

	dist := prev[lenB]
	sim := 1.0 - float64(dist)/float64(maxLen)
	return math.Max(0.0, sim)
}

func clampRunes(s string, maxRunes int) string {
	if len(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
