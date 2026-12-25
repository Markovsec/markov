package rules

import (
	"math"
	"strings"

	"github.com/Markovsec/markov/pkg/markov"
)

const floatEqEpsilon = 1e-9

// FeatureSnapshot holds all pre-computed numeric/boolean risk features for a single request.
// Populated by internal/engine/pipeline.go and evaluated lock-free against CompiledRuleSet.
type FeatureSnapshot struct {
	EventType            string
	AmountMinor          int64
	HasNameComparison    bool
	NameSimilarity       float64 // [0, 1] when HasNameComparison is true
	EmailEntropy         float64
	EWMAZScore           float64
	MarkovLogOdds        float64
	MarkovRapidHop       bool
	IsDormantCashout     bool
	PhoneVelocity1m      int64
	DeviceAccounts24h    int64
	SubnetEntities10m    int64
	DestAccountSenders1h int64
	ThreatFeedHit        bool
}

// EvalResult contains the triggered Bayesian signals, hard-block status, and the exact
// ruleset snapshot metadata used for audit traceability.
type EvalResult struct {
	RuleSetVersion  string
	RuleSetChecksum string
	Signals         []markov.Signal
	HardBlock       bool
	HardBlockRule   string
}

// Evaluate runs all active compiled rules against snap in O(R) time with zero map lookups
// on the feature side and zero allocations when no rules trigger.
// Safe for concurrent calls and nil receivers.
func (rs *CompiledRuleSet) Evaluate(snap *FeatureSnapshot) EvalResult {
	if rs == nil || snap == nil || len(rs.rules) == 0 {
		return EvalResult{}
	}

	eventUpper := normalizeEventType(snap.EventType)

	res := EvalResult{
		RuleSetVersion:  rs.Version,
		RuleSetChecksum: rs.Checksum,
	}

	for i := range rs.rules {
		r := &rs.rules[i]

		if r.eventFilter != nil {
			if eventUpper == "" {
				continue
			}
			if _, ok := r.eventFilter[eventUpper]; !ok {
				continue
			}
		}

		val, present := extractFeature(snap, r.field)
		if !present || math.IsNaN(val) || math.IsInf(val, 0) {
			continue
		}

		if compareOp(val, r.op, r.threshold) {
			if res.Signals == nil {
				res.Signals = make([]markov.Signal, 0, 4)
			}
			res.Signals = append(res.Signals, markov.Signal{
				Code:         r.id,
				Family:       r.family,
				LogOddsDelta: r.logOddsDelta,
				Description:  r.description,
			})
			if r.hardBlock && !res.HardBlock {
				res.HardBlock = true
				res.HardBlockRule = r.id
			}
		}
	}

	return res
}

// normalizeEventType trims whitespace and uppercases s without allocating if already uppercase ASCII.
func normalizeEventType(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			return strings.ToUpper(s)
		}
	}
	return s
}

func extractFeature(s *FeatureSnapshot, f fieldID) (float64, bool) {
	switch f {
	case fieldThreatFeedHit:
		return boolToFloat(s.ThreatFeedHit), true
	case fieldNameSimilarity:
		if !s.HasNameComparison {
			return 0, false
		}
		return s.NameSimilarity, true
	case fieldDestAccountSenders1h:
		return float64(s.DestAccountSenders1h), true
	case fieldPhoneVelocity1m:
		return float64(s.PhoneVelocity1m), true
	case fieldEWMAZScore:
		return s.EWMAZScore, true
	case fieldDeviceAccounts24h:
		return float64(s.DeviceAccounts24h), true
	case fieldSubnetEntities10m:
		return float64(s.SubnetEntities10m), true
	case fieldEmailEntropy:
		return s.EmailEntropy, true
	case fieldMarkovRapidHop:
		return boolToFloat(s.MarkovRapidHop), true
	case fieldIsDormantCashout:
		return boolToFloat(s.IsDormantCashout), true
	case fieldAmountMinor:
		return float64(s.AmountMinor), true
	case fieldMarkovLogOdds:
		return s.MarkovLogOdds, true
	default:
		return 0, false
	}
}

func compareOp(val float64, op opID, threshold float64) bool {
	switch op {
	case opGT:
		return val > threshold
	case opGTE:
		return val >= threshold
	case opLT:
		return val < threshold
	case opLTE:
		return val <= threshold
	case opEQ:
		return math.Abs(val-threshold) <= floatEqEpsilon
	case opNEQ:
		return math.Abs(val-threshold) > floatEqEpsilon
	default:
		return false
	}
}

func boolToFloat(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}
