package mathcore

import (
	"math"

	"github.com/Markovsec/markov/pkg/markov"
)

const (
	defaultBasePrior = 0.02
	defaultFamilyCap = 2.5
)

// BayesianScorer performs bucket-capped Bayesian log-odds updating.
// Capping per SignalFamily prevents correlated signals (e.g., new_device + new_subnet)
// from double-counting evidence and inflating false positives.
type BayesianScorer struct {
	BasePriorProb float64
	FamilyCaps    map[markov.SignalFamily]float64
	DefaultCap    float64
}

// DefaultBayesianScorer returns calibrated production defaults (2% base fraud prior).
// It is safe to use as a singleton; the returned struct is immutable.
// The FamilyCaps map is pre-populated with calibrated caps for the 4 core signal families.
// The caps are designed to limit the influence of correlated signals on the overall fraud probability.
// This mathematical approach ensures that the scoring remains robust and reliable, even in the presence of multiple signals from the same family.
// We attempt to keep the caps conservative to avoid overestimating fraud risk while still allowing for meaningful differentiation between legitimate and fraudulent behavior.
// We also intend to avoid false positives by preventing any single family from dominating the scoring process, which could lead to incorrect assessments of fraud probability.
func DefaultBayesianScorer() *BayesianScorer {
	return &BayesianScorer{
		BasePriorProb: defaultBasePrior,
		DefaultCap:    defaultFamilyCap,
		FamilyCaps: map[markov.SignalFamily]float64{
			markov.FamilyIdentity:      3.5,
			markov.FamilyVelocity:      3.0,
			markov.FamilyDeviceNetwork: 2.5,
			markov.FamilySequence:      3.0,
		},
	}
}

// Score computes the calibrated posterior fraud probability in [0, 1] and integer score [0, 100].
// Uses a zero-allocation stack array for the 4 core signal families and guards against NaN/Inf.
func (b *BayesianScorer) Score(signals []markov.Signal) (prob float64, score int) {
	if b == nil {
		b = DefaultBayesianScorer()
	}

	prior := b.BasePriorProb
	if math.IsNaN(prior) || math.IsInf(prior, 0) || prior <= 0 {
		prior = defaultBasePrior
	}
	if prior < 0.0001 {
		prior = 0.0001
	} else if prior > 0.9999 {
		prior = 0.9999
	}

	fallbackCap := b.DefaultCap
	if math.IsNaN(fallbackCap) || math.IsInf(fallbackCap, 0) || fallbackCap <= 0 {
		fallbackCap = defaultFamilyCap
	}

	// Stack-allocated accumulators for the 4 core families (zero heap allocs on hot path).
	// Index mapping: 0=Identity, 1=Velocity, 2=DeviceNetwork, 3=Sequence.
	var coreTotals [4]float64
	var corePresent [4]bool
	var customTotals map[markov.SignalFamily]float64

	for _, sig := range signals {
		if math.IsNaN(sig.LogOddsDelta) || math.IsInf(sig.LogOddsDelta, 0) {
			continue
		}
		switch sig.Family {
		case markov.FamilyIdentity:
			coreTotals[0] += sig.LogOddsDelta
			corePresent[0] = true
		case markov.FamilyVelocity:
			coreTotals[1] += sig.LogOddsDelta
			corePresent[1] = true
		case markov.FamilyDeviceNetwork:
			coreTotals[2] += sig.LogOddsDelta
			corePresent[2] = true
		case markov.FamilySequence:
			coreTotals[3] += sig.LogOddsDelta
			corePresent[3] = true
		default:
			if customTotals == nil {
				customTotals = make(map[markov.SignalFamily]float64, 2)
			}
			customTotals[sig.Family] += sig.LogOddsDelta
		}
	}

	logOdds := math.Log(prior / (1.0 - prior))

	coreFamilies := [4]markov.SignalFamily{
		markov.FamilyIdentity,
		markov.FamilyVelocity,
		markov.FamilyDeviceNetwork,
		markov.FamilySequence,
	}

	for i, fam := range coreFamilies {
		if !corePresent[i] {
			continue
		}
		logOdds += clampDelta(coreTotals[i], b.capFor(fam, fallbackCap))
	}
	for fam, delta := range customTotals {
		logOdds += clampDelta(delta, b.capFor(fam, fallbackCap))
	}

	prob = stableSigmoid(logOdds)
	score = int(math.Round(prob * 100.0))
	if score < 0 {
		score = 0
	} else if score > 100 {
		score = 100
	}
	return prob, score
}

func (b *BayesianScorer) capFor(fam markov.SignalFamily, fallback float64) float64 {
	if c, ok := b.FamilyCaps[fam]; ok && !math.IsNaN(c) && !math.IsInf(c, 0) && c > 0 {
		return c
	}
	return fallback
}


// clampDelta caps the log-odds delta to the specified cap value, preventing extreme values from skewing the overall score.
// It returns the clamped delta, which is used in the Bayesian scoring calculation to ensure that no single signal family can dominate the final fraud probability.
// This function is critical for maintaining the integrity of the scoring process, as it helps to mitigate the risk of false positives caused by correlated signals or outliers in the data.
func clampDelta(delta, capVal float64) float64 {
	if delta > capVal {
		return capVal
	}
	if delta < -capVal {
		return -capVal
	}
	return delta
}

// stableSigmoid avoids math.Exp overflow for extreme negative log-odds.
func stableSigmoid(x float64) float64 {
	if x >= 0 {
		return 1.0 / (1.0 + math.Exp(-x))
	}
	ex := math.Exp(x)
	return ex / (1.0 + ex)
}