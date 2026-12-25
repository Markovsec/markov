package mathcore

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Markovsec/markov/pkg/markov"
)

func TestTokenSortedJaroWinkler_NigerianNames(t *testing.T) {
	tests := []struct {
		name   string
		a, b   string
		minSim float64
		maxSim float64
	}{
		{"transposed surname", "Daniel Abdul", "Abdul Daniel", 0.99, 1.0},
		{"middle name drop", "Daniel Abdul Ojonimi", "Daniel Abdul", 0.99, 1.0},
		{"nigerian honorific title", "Alhaji Engr. Mohammed Ibrahim", "Muhammad Ebrahim", 0.90, 1.0},
		{"hyphenated surname", "Adebayo-Ojo Tunde", "Tunde Adebayo Ojo", 0.99, 1.0},
		{"phonetic drift Chukwuemeka", "Chukwuemeka Okafor", "Chukwemeka Okafor", 0.95, 1.0},
		{"distinct vowel names not collapsed", "Bola Adeyemi", "Bala Adeyemi", 0.70, 0.96},
		{"completely different", "Adebayo Tunde", "Chinedu Eze", 0.0, 0.65},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sim := TokenSortedJaroWinkler(tc.a, tc.b)
			if sim < tc.minSim || sim > tc.maxSim {
				t.Errorf("TokenSortedJaroWinkler(%q, %q) = %.4f, want [%.2f, %.2f]",
					tc.a, tc.b, sim, tc.minSim, tc.maxSim)
			}
		})
	}
}

func TestStringMath_DoSCap(t *testing.T) {
	huge := strings.Repeat("a", 50_000)
	if sim := JaroWinkler(huge, huge); sim != 1.0 {
		t.Fatalf("expected 1.0 for clamped identical huge strings, got %.4f", sim)
	}
	if sim := NormalizedLevenshtein(huge, huge); sim != 1.0 {
		t.Fatalf("expected 1.0 for clamped Levenshtein, got %.4f", sim)
	}
}

func TestShannonEntropy_BotAndEdgeCases(t *testing.T) {
	human := EmailLocalEntropy("Abdul.Daniel@gmail.com")
	bot := EmailLocalEntropy("x9k2m8p4q7z1w3v5@gmail.com")
	if bot <= human {
		t.Fatalf("expected bot entropy (%.2f) > human entropy (%.2f)", bot, human)
	}
	if bot < 3.6 {
		t.Fatalf("expected synthetic handle entropy >= 3.6, got %.2f", bot)
	}
	if got := EmailLocalEntropy("@gmail.com"); got != 0.0 {
		t.Fatalf("expected 0.0 for empty local part, got %.2f", got)
	}
	// Sub-addressing '+' tag should be stripped so aliases match base handle entropy
	base := EmailLocalEntropy("Abdul@gmail.com")
	tagged := EmailLocalEntropy("Abdul+fintech99@gmail.com")
	if base != tagged {
		t.Fatalf("expected +tag stripped entropy (%.4f) == base (%.4f)", tagged, base)
	}
}

func TestBayesianScorer_BucketCappingAndNaNSafety(t *testing.T) {
	scorer := DefaultBayesianScorer()

	// Correlated single-family signals must stay capped
	correlated := []markov.Signal{
		{Code: "new_device", Family: markov.FamilyDeviceNetwork, LogOddsDelta: 2.0},
		{Code: "new_subnet", Family: markov.FamilyDeviceNetwork, LogOddsDelta: 2.0},
		{Code: "emulator", Family: markov.FamilyDeviceNetwork, LogOddsDelta: 2.0},
		{Code: "corrupt_nan", Family: markov.FamilyIdentity, LogOddsDelta: math.NaN()},
		{Code: "corrupt_inf", Family: markov.FamilyVelocity, LogOddsDelta: math.Inf(1)},
	}
	probCapped, scoreCapped := scorer.Score(correlated)
	if math.IsNaN(probCapped) || probCapped >= 0.50 || scoreCapped >= 50 {
		t.Fatalf("bucket cap or NaN guard failed: prob=%.4f score=%d", probCapped, scoreCapped)
	}

	// Independent multi-family signals must push probability high
	multiFamily := []markov.Signal{
		{Code: "name_mismatch", Family: markov.FamilyIdentity, LogOddsDelta: 3.0},
		{Code: "mule_velocity", Family: markov.FamilyVelocity, LogOddsDelta: 2.5},
		{Code: "sleeper_cashout", Family: markov.FamilySequence, LogOddsDelta: 2.3},
	}
	probHigh, scoreHigh := scorer.Score(multiFamily)
	if probHigh < 0.85 || scoreHigh < 85 {
		t.Fatalf("expected multi-family fraud prob >= 0.85, got %.4f (score=%d)", probHigh, scoreHigh)
	}
}

func TestLogEWMA_WinsorizationAndSelfHealing(t *testing.T) {
	cfg := DefaultEWMAConfig()
	var stats markov.AccountStats

	// 6 normal ₦5,000 (500,000 kobo) transactions
	for i := 0; i < 6; i++ {
		_, stats = EvaluateAndUpdateEWMA(stats, 500_000, cfg)
	}

	// Attack #1: Sudden ₦500,000 (50,000,000 kobo) cashout
	z1, statsAfterAttack1 := EvaluateAndUpdateEWMA(stats, 50_000_000, cfg)
	if z1 < 3.0 {
		t.Fatalf("expected Z-score >= 3.0 for 100x amount spike, got %.2f", z1)
	}

	// Attack #2 seconds later: Winsorization ensures the baseline wasn't poisoned
	z2, _ := EvaluateAndUpdateEWMA(statsAfterAttack1, 50_000_000, cfg)
	if z2 < 3.0 {
		t.Fatalf("Winsorization failed: second ₦500k attack dropped to Z=%.2f", z2)
	}

	// Self-healing from corrupted NaN store state
	corrupt := markov.AccountStats{Count: 10, EWMA: math.NaN(), Variance: math.Inf(1)}
	zHeal, healed := EvaluateAndUpdateEWMA(corrupt, 500_000, EWMAConfig{})
	if math.IsNaN(zHeal) || math.IsInf(zHeal, 0) || healed.Count != 1 {
		t.Fatalf("EWMA failed to self-heal from corrupt state: z=%.2f count=%d", zHeal, healed.Count)
	}
}

func TestMarkovChain_SleeperAndRapidHop(t *testing.T) {
	chain := DefaultMarkovChain()
	now := time.Now().UTC()

	// 1. Sleeper takeover (30 days inactive -> CASHOUT)
	res := chain.ScoreTransition(markov.StateLogin, now.Add(-30*24*time.Hour), markov.StateCashout, now)
	if res.FromState != markov.StateDormant || res.LogOddsDelta < 2.0 {
		t.Fatalf("expected DORMANT->CASHOUT high delta, got from=%s delta=%.2f", res.FromState, res.LogOddsDelta)
	}

	// 2. Rapid mule hop (DEPOSIT -> CASHOUT in 45 seconds)
	rapid := chain.ScoreTransition(markov.StateDeposit, now.Add(-45*time.Second), markov.StateCashout, now)
	if !rapid.RapidHop || rapid.LogOddsDelta < 1.5 {
		t.Fatalf("expected rapid-hop boost, got rapid=%v delta=%.2f", rapid.RapidHop, rapid.LogOddsDelta)
	}

	// 3. Normal multi-day withdrawal (DEPOSIT -> CASHOUT 3 days later) should NOT penalize
	normal := chain.ScoreTransition(markov.StateDeposit, now.Add(-72*time.Hour), markov.StateCashout, now)
	if normal.RapidHop || normal.LogOddsDelta != 0 {
		t.Fatalf("expected 0 delta for 3-day withdrawal, got rapid=%v delta=%.2f", normal.RapidHop, normal.LogOddsDelta)
	}

	// 4. Nil-receiver safety
	var nilChain *MarkovChain
	safe := nilChain.ScoreTransition(markov.StateLogin, now, markov.StateUnknown, now)
	if !safe.Compressed {
		t.Fatalf("expected nil receiver to safely compress StateUnknown")
	}
}

// BenchmarkMathCorePipeline_Parallel verifies sub-millisecond throughput under high concurrency.
func BenchmarkMathCorePipeline_Parallel(b *testing.B) {
	scorer := DefaultBayesianScorer()
	chain := DefaultMarkovChain()
	ewmaCfg := DefaultEWMAConfig()
	now := time.Now().UTC()
	lastSeen := now.Add(-20 * 24 * time.Hour)
	baseStats := markov.AccountStats{
		Count:     10,
		EWMA:      13.1,
		Variance:  0.25,
		LastState: markov.StateLogin,
		LastSeen:  lastSeen,
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			sim := TokenSortedJaroWinkler("Daniel Abdul Ojonimi", "Abdul Daniel")
			ent := EmailLocalEntropy("x9k2m8p4q7z1@gmail.com")
			z, _ := EvaluateAndUpdateEWMA(baseStats, 50_000_000, ewmaCfg)
			tr := chain.ScoreTransition(baseStats.LastState, baseStats.LastSeen, markov.StateCashout, now)

			signals := []markov.Signal{
				{Code: "name_sim", Family: markov.FamilyIdentity, LogOddsDelta: (1.0 - sim) * 3.0},
				{Code: "bot_email", Family: markov.FamilyDeviceNetwork, LogOddsDelta: ent * 0.3},
				{Code: "ewma_spike", Family: markov.FamilyVelocity, LogOddsDelta: z * 0.5},
				{Code: "markov_jump", Family: markov.FamilySequence, LogOddsDelta: tr.LogOddsDelta},
			}
			_, _ = scorer.Score(signals)
		}
	})
}
