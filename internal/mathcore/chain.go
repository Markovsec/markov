package mathcore

import (
	"math"
	"time"

	"github.com/Markovsec/markov/pkg/markov"
)

const (
	minTransitionProb     = 1e-6
	rareProbThreshold     = 0.10
	defaultTransitionProb = 0.15
	defaultDormancyWindow = 14 * 24 * time.Hour
	defaultRapidHopWindow = 10 * time.Minute
)

// MarkovChain models high-signal behavioral state transitions.
// Read-only/unknown noise events are ignored (state compression).
// Strictly immutable after construction for lock-free concurrent reads.
type MarkovChain struct {
	transitions    map[markov.EventState]map[markov.EventState]float64
	defaultProb    float64
	dormancyWindow time.Duration
	rapidHopWindow time.Duration
}

// DefaultMarkovChain returns a pre-calibrated Nigerian fintech transition matrix.
// Low transition probabilities (e.g., DORMANT -> CASHOUT, NEW_DEVICE -> CASHOUT)
// produce high positive log-odds anomaly deltas.
func DefaultMarkovChain() *MarkovChain {
	return &MarkovChain{
		defaultProb:    defaultTransitionProb,
		dormancyWindow: defaultDormancyWindow,
		rapidHopWindow: defaultRapidHopWindow,
		transitions: map[markov.EventState]map[markov.EventState]float64{
			markov.StateDormant: {
				markov.StateLogin:      0.60,
				markov.StateDeposit:    0.20,
				markov.StateNewDevice:  0.04,
				markov.StateAuthChange: 0.03,
				markov.StateLimitUp:    0.02,
				markov.StateCashout:    0.01,
			},
			markov.StateNewDevice: {
				markov.StateLogin:      0.55,
				markov.StateDeposit:    0.20,
				markov.StateAuthChange: 0.05,
				markov.StateLimitUp:    0.03,
				markov.StateCashout:    0.02,
			},
			markov.StateAuthChange: {
				markov.StateLogin:   0.60,
				markov.StateDeposit: 0.15,
				markov.StateLimitUp: 0.04,
				markov.StateCashout: 0.02,
			},
			markov.StateDeposit: {
				markov.StateLogin:   0.35,
				markov.StateDeposit: 0.30,
				markov.StateCashout: 0.25, // Normal multi-day withdrawal; rapid hops are boosted below
			},
			markov.StateLimitUp: {
				markov.StateDeposit: 0.30,
				markov.StateCashout: 0.03,
			},
			markov.StateLogin: {
				markov.StateDeposit: 0.35,
				markov.StateCashout: 0.30,
				markov.StateKYCStep: 0.20,
				markov.StateLogin:   0.40,
			},
		},
	}
}

// TransitionResult captures the probability and risk delta of a state jump.
// Results are used to compute log-odds deltas for Bayesian scoring.
// RapidHop is true if the transition is a known mule hop (DEPOSIT -> CASHOUT within 10 minutes).
// Compressed is true if the event was ignored as noise (e.g., StateUnknown).
// However, the FromState and ToState fields always reflect the effective states used for scoring, even if the event was compressed.
type TransitionResult struct {
	FromState    markov.EventState
	ToState      markov.EventState
	Probability  float64
	LogOddsDelta float64
	RapidHop     bool
	Compressed   bool // True if the event was ignored as noise
}

// ScoreTransition evaluates moving from prevState -> nextState.
// Promotes inactive accounts to StateDormant after dormancyWindow, and applies
// rapid-hop boosting for DEPOSIT -> CASHOUT within rapidHopWindow.
func (m *MarkovChain) ScoreTransition(
	prevState markov.EventState,
	lastSeen time.Time,
	nextState markov.EventState,
	now time.Time,
) TransitionResult {
	if m == nil {
		m = DefaultMarkovChain()
	}
	if nextState == markov.StateUnknown {
		return TransitionResult{
			FromState:  prevState,
			ToState:    nextState,
			Compressed: true,
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	dormancyWin := m.dormancyWindow
	if dormancyWin <= 0 {
		dormancyWin = defaultDormancyWindow
	}
	rapidWin := m.rapidHopWindow
	if rapidWin <= 0 {
		rapidWin = defaultRapidHopWindow
	}
	defProb := m.defaultProb
	if math.IsNaN(defProb) || math.IsInf(defProb, 0) || defProb <= 0 {
		defProb = defaultTransitionProb
	}

	var elapsed time.Duration
	hasLastSeen := !lastSeen.IsZero()
	if hasLastSeen {
		elapsed = now.Sub(lastSeen)
		if elapsed < 0 {
			elapsed = 0 // Guard against minor distributed clock skew
		}
	}

	effectivePrev := prevState
	if effectivePrev == markov.StateUnknown {
		effectivePrev = markov.StateLogin
	}
	if hasLastSeen && elapsed >= dormancyWin {
		effectivePrev = markov.StateDormant
	}

	prob := defProb
	if nextMap, ok := m.transitions[effectivePrev]; ok {
		if p, exists := nextMap[nextState]; exists {
			prob = p
		}
	}

	// Time-decay rapid-hop check: DEPOSIT -> CASHOUT within 10 minutes is a mule hop.
	rapidHop := false
	if effectivePrev == markov.StateDeposit && nextState == markov.StateCashout && hasLastSeen && elapsed <= rapidWin {
		rapidHop = true
		if prob > 0.015 {
			prob = 0.015 // Strong rapid-hop anomaly (~+1.90 log-odds)
		}
	}

	// Clamp probability to prevent math.Log(<= 0) returning -Inf or NaN.
	if math.IsNaN(prob) || math.IsInf(prob, 0) || prob < minTransitionProb {
		prob = minTransitionProb
	} else if prob > 1.0 {
		prob = 1.0
	}

	var delta float64
	if prob < rareProbThreshold {
		delta = -math.Log(prob / rareProbThreshold)
	}

	return TransitionResult{
		FromState:    effectivePrev,
		ToState:      nextState,
		Probability:  prob,
		LogOddsDelta: delta,
		RapidHop:     rapidHop,
	}
}
