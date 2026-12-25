package rules

import (
	"math"
	"strings"
	"testing"
)

func TestLoadDefault_NigeriaPackValid(t *testing.T) {
	rs, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault() failed: %v", err)
	}
	if rs.Version == "" || len(rs.Checksum) != 64 {
		t.Fatalf("expected non-empty version and 64-char SHA-256 checksum, got version=%q checksum=%q",
			rs.Version, rs.Checksum)
	}
	if rs.RuleCount() < 8 {
		t.Fatalf("unexpected default rule count: %d", rs.RuleCount())
	}
	if rs.Thresholds.Review != 45 || rs.Thresholds.Block != 75 {
		t.Fatalf("unexpected thresholds: %+v", rs.Thresholds)
	}
}

func TestLoadFromBytes_RejectsInvalidSchemas(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "unknown field",
			yaml: "version: v1\nthresholds:\n  review: 40\n  block: 70\nrules:\n  - id: R1\n    enabled: true\n    family: identity\n    field: made_up_field\n    operator: gt\n    threshold: 1\n    log_odds_delta: 1.0\n",
			want: "unknown field",
		},
		{
			name: "disabled rule still validated",
			yaml: "version: v1\nthresholds:\n  review: 40\n  block: 70\nrules:\n  - id: R_DISABLED\n    enabled: false\n    family: identity\n    field: bad_field\n    operator: gt\n    threshold: 1\n    log_odds_delta: 1.0\n",
			want: "unknown field",
		},
		{
			name: "duplicate rule id",
			yaml: "version: v1\nthresholds:\n  review: 40\n  block: 70\nrules:\n  - id: DUP\n    enabled: true\n    family: identity\n    field: threat_feed_hit\n    operator: eq\n    threshold: 1\n    log_odds_delta: 1.0\n  - id: DUP\n    enabled: true\n    family: velocity\n    field: phone_velocity_1m\n    operator: gte\n    threshold: 5\n    log_odds_delta: 1.0\n",
			want: "duplicate rule id",
		},
		{
			name: "invalid thresholds",
			yaml: "version: v1\nthresholds:\n  review: 80\n  block: 70\nrules: []\n",
			want: "invalid thresholds",
		},
		{
			name: "out-of-range log_odds_delta",
			yaml: "version: v1\nthresholds:\n  review: 40\n  block: 70\nrules:\n  - id: TYPO\n    enabled: true\n    family: identity\n    field: threat_feed_hit\n    operator: eq\n    threshold: 1\n    log_odds_delta: 250.0\n",
			want: "out-of-range log_odds_delta",
		},
		{
			name: "empty event_type entry",
			yaml: "version: v1\nthresholds:\n  review: 40\n  block: 70\nrules:\n  - id: BAD_EVT\n    enabled: true\n    family: velocity\n    field: ewma_zscore\n    operator: gte\n    threshold: 3\n    log_odds_delta: 2.0\n    event_types: [\"CASHOUT\", \"   \"]\n",
			want: "empty event_type",
		},
		{
			name: "multi-document yaml rejected",
			yaml: "version: v1\nthresholds:\n  review: 40\n  block: 70\nrules: []\n---\nversion: v2\n",
			want: "multiple YAML documents",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFromBytes([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	// Oversized payload guardrail (> 1 MiB)
	huge := make([]byte, maxRulesYAMLBytes+1)
	if _, err := LoadFromBytes(huge); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size limit error, got %v", err)
	}
}

func TestEvaluate_NigeriaPackScenarios(t *testing.T) {
	rs, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}

	// 1. Clean legitimate user: zero signals, nil slice (zero alloc), snapshot metadata stamped
	clean := rs.Evaluate(&FeatureSnapshot{
		EventType:            "CASHOUT",
		HasNameComparison:    true,
		NameSimilarity:       0.95,
		EmailEntropy:         2.8,
		EWMAZScore:           0.4,
		PhoneVelocity1m:      1,
		DeviceAccounts24h:    1,
		SubnetEntities10m:    45, // Below CGNAT threshold of 100
		DestAccountSenders1h: 1,
	})
	if len(clean.Signals) != 0 || clean.HardBlock {
		t.Fatalf("expected 0 signals for clean user, got %+v", clean)
	}
	if clean.RuleSetVersion != rs.Version || clean.RuleSetChecksum != rs.Checksum {
		t.Fatalf("missing ruleset metadata on EvalResult: %+v", clean)
	}

	// 2. Mule-sink fan-in + rapid hop + EWMA spike: multi-signal escalation, non-hard-block
	mule := rs.Evaluate(&FeatureSnapshot{
		EventType:            " cashout ", // Verifies trim + uppercase normalization
		DestAccountSenders1h: 6,
		MarkovRapidHop:       true,
		EWMAZScore:           3.8,
	})
	if mule.HardBlock {
		t.Fatalf("expected NG_MULE_SINK_FANIN not to hard-block POS/merchants, got %+v", mule)
	}
	if len(mule.Signals) < 3 {
		t.Fatalf("expected >= 3 signals for mule attack, got %d (%+v)", len(mule.Signals), mule.Signals)
	}

	// 3. Confirmed ThreatFeed hit: MUST trigger HardBlock
	threat := rs.Evaluate(&FeatureSnapshot{
		EventType:     "LOGIN",
		ThreatFeedHit: true,
	})
	if !threat.HardBlock || threat.HardBlockRule != "NG_THREAT_FEED_HIT" {
		t.Fatalf("expected NG_THREAT_FEED_HIT hard block, got %+v", threat)
	}

	// 4. Event-type scoping: CASHOUT-only rules must NOT fire on LOGIN
	loginOnly := rs.Evaluate(&FeatureSnapshot{
		EventType:            "LOGIN",
		DestAccountSenders1h: 20,
		EWMAZScore:           6.0,
		MarkovRapidHop:       true,
		IsDormantCashout:     true,
		EmailEntropy:         4.5, // Scoped to SIGNUP/KYC_STEP
	})
	if len(loginOnly.Signals) != 0 {
		t.Fatalf("event_types scoping leaked on LOGIN: %+v", loginOnly.Signals)
	}

	// 5. Name comparison omitted (HasNameComparison=false) must NOT trigger name mismatch
	noName := rs.Evaluate(&FeatureSnapshot{
		EventType:         "KYC_STEP",
		HasNameComparison: false,
		NameSimilarity:    0.0,
	})
	if len(noName.Signals) != 0 {
		t.Fatalf("expected 0 signals when HasNameComparison=false, got %+v", noName.Signals)
	}
}

func TestEvaluate_DefensiveGuards(t *testing.T) {
	var nilRS *CompiledRuleSet
	if nilRS.RuleCount() != 0 {
		t.Fatal("expected 0 RuleCount on nil receiver")
	}
	if res := nilRS.Evaluate(&FeatureSnapshot{ThreatFeedHit: true}); len(res.Signals) != 0 {
		t.Fatalf("expected empty result on nil receiver, got %+v", res)
	}

	rs, _ := LoadDefault()
	if res := rs.Evaluate(nil); len(res.Signals) != 0 {
		t.Fatalf("expected empty result on nil snapshot, got %+v", res)
	}

	// NaN/Inf features must be safely ignored without triggering rules
	poison := rs.Evaluate(&FeatureSnapshot{
		EventType:         "CASHOUT",
		HasNameComparison: true,
		NameSimilarity:    math.NaN(),
		EWMAZScore:        math.Inf(1),
		EmailEntropy:      math.NaN(),
	})
	if len(poison.Signals) != 0 {
		t.Fatalf("NaN/Inf features unexpectedly triggered rules: %+v", poison.Signals)
	}
}

func BenchmarkEvaluate_CleanPath_Parallel(b *testing.B) {
	rs, _ := LoadDefault()
	snap := &FeatureSnapshot{
		EventType:            "CASHOUT",
		HasNameComparison:    true,
		NameSimilarity:       0.96,
		EmailEntropy:         2.5,
		EWMAZScore:           0.3,
		PhoneVelocity1m:      1,
		DeviceAccounts24h:    1,
		SubnetEntities10m:    20,
		DestAccountSenders1h: 1,
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = rs.Evaluate(snap)
		}
	})
}

func BenchmarkEvaluate_HotPath_Parallel(b *testing.B) {
	rs, _ := LoadDefault()
	snap := &FeatureSnapshot{
		EventType:            "CASHOUT",
		HasNameComparison:    true,
		NameSimilarity:       0.72,
		EmailEntropy:         3.8,
		EWMAZScore:           3.4,
		PhoneVelocity1m:      7,
		DeviceAccounts24h:    4,
		SubnetEntities10m:    120,
		DestAccountSenders1h: 6,
		MarkovRapidHop:       true,
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = rs.Evaluate(snap)
		}
	})
}
