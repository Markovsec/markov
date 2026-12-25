package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Markovsec/markov/internal/mathcore"
	"github.com/Markovsec/markov/internal/privacy"
	"github.com/Markovsec/markov/internal/rules"
	"github.com/Markovsec/markov/pkg/markov"
)

const (
	defaultThreatFeedTimeout = 5 * time.Millisecond // Keeps total p99 well inside the 15ms budget
	phoneVelocityWindow      = time.Minute
	subnetEntityWindow       = 10 * time.Minute
	destAccountFanInWindow   = time.Hour
	deviceAccountWindow      = 24 * time.Hour
)

var (
	ErrNilPipeline = errors.New("engine: pipeline is nil")
	ErrNilRequest  = errors.New("engine: request cannot be nil")
	ErrNilHasher   = errors.New("engine: privacy hasher is required")
	ErrNilStore    = errors.New("engine: state store is required")
	ErrNilRuleSet  = errors.New("engine: compiled ruleset cannot be nil")
)

// Config wires all dependencies and tuning parameters for the Markov evaluation pipeline.
type Config struct {
	Hasher            *privacy.Hasher
	Store             markov.Store
	RuleSet           *rules.CompiledRuleSet   // Optional; defaults to embedded Nigeria Pack
	ThreatFeed        markov.ThreatFeed        // Optional consortium threat feed
	ThreatFeedTimeout time.Duration            // Optional; defaults to 5ms
	EWMA              *mathcore.EWMAConfig     // Optional; defaults to mathcore.DefaultEWMAConfig()
	MarkovChain       *mathcore.MarkovChain    // Optional; defaults to mathcore.DefaultMarkovChain()
	BayesianScorer    *mathcore.BayesianScorer // Optional; defaults to mathcore.DefaultBayesianScorer()
	Clock             func() time.Time         // Optional; defaults to time.Now
}

// Pipeline is the end-to-end fraud evaluation engine implementing pkg/markov.Evaluator.
// Safe for high-concurrency use; supports lock-free rule hot-reloading via ReloadRules.
type Pipeline struct {
	hasher            *privacy.Hasher
	store             markov.Store
	threatFeed        markov.ThreatFeed
	threatFeedTimeout time.Duration
	ewmaCfg           mathcore.EWMAConfig
	markovChain       *mathcore.MarkovChain
	bayesianScorer    *mathcore.BayesianScorer
	nowFn             func() time.Time

	ruleSet atomic.Pointer[rules.CompiledRuleSet]
}

// Compile-time check that *Pipeline implements markov.Evaluator.
var _ markov.Evaluator = (*Pipeline)(nil)

// NewPipeline validates dependencies and initializes the evaluation pipeline.
func NewPipeline(cfg Config) (*Pipeline, error) {
	if cfg.Hasher == nil {
		return nil, ErrNilHasher
	}
	if cfg.Store == nil {
		return nil, ErrNilStore
	}

	rs := cfg.RuleSet
	if rs == nil {
		var err error
		rs, err = rules.LoadDefault()
		if err != nil {
			return nil, fmt.Errorf("engine: load default rules: %w", err)
		}
	}

	tfTimeout := cfg.ThreatFeedTimeout
	if tfTimeout <= 0 {
		tfTimeout = defaultThreatFeedTimeout
	}

	ewmaCfg := mathcore.DefaultEWMAConfig()
	if cfg.EWMA != nil {
		ewmaCfg = *cfg.EWMA
	}

	mc := cfg.MarkovChain
	if mc == nil {
		mc = mathcore.DefaultMarkovChain()
	}

	bs := cfg.BayesianScorer
	if bs == nil {
		bs = mathcore.DefaultBayesianScorer()
	}

	nowFn := cfg.Clock
	if nowFn == nil {
		nowFn = time.Now
	}

	p := &Pipeline{
		hasher:            cfg.Hasher,
		store:             cfg.Store,
		threatFeed:        cfg.ThreatFeed,
		threatFeedTimeout: tfTimeout,
		ewmaCfg:           ewmaCfg,
		markovChain:       mc,
		bayesianScorer:    bs,
		nowFn:             nowFn,
	}
	p.ruleSet.Store(rs)

	return p, nil
}

// ReloadRules atomically swaps the active CompiledRuleSet with zero lock contention.
// In-flight evaluations finish against their captured snapshot cleanly.
func (p *Pipeline) ReloadRules(rs *rules.CompiledRuleSet) error {
	if p == nil {
		return ErrNilPipeline
	}
	if rs == nil {
		return ErrNilRuleSet
	}
	p.ruleSet.Store(rs)
	return nil
}

// RuleSetMeta returns the active ruleset version and SHA-256 checksum for health/audit reporting.
func (p *Pipeline) RuleSetMeta() (version, checksum string) {
	if p == nil {
		return "", ""
	}
	if rs := p.ruleSet.Load(); rs != nil {
		return rs.Version, rs.Checksum
	}
	return "", ""
}

// Ping verifies the underlying state store is reachable and ready.
func (p *Pipeline) Ping(ctx context.Context) error {
	if p == nil {
		return ErrNilPipeline
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return p.store.Ping(ctx)
}

// Evaluate runs the full zero-PII tokenization, behavioral math, state lookup,
// rule evaluation, Bayesian scoring, and defense-in-depth scrubbing pipeline.
func (p *Pipeline) Evaluate(ctx context.Context, req *markov.Request) (markov.Decision, error) {
	if p == nil {
		return markov.Decision{}, ErrNilPipeline
	}
	if req == nil {
		return markov.Decision{}, ErrNilRequest
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return markov.Decision{}, err
	}

	start := p.nowFn()
	now := start
	if !req.Timestamp.IsZero() {
		now = req.Timestamp
	}

	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID == "" {
		tenantID = "default"
	}

	rs := p.ruleSet.Load()
	if rs == nil {
		return markov.Decision{}, ErrNilRuleSet
	}

	// 1. Privacy Boundary: Normalize and HMAC-SHA256 tokenize all PII strictly in memory.
	tok := p.hasher.TokenizeRequest(req)

	eventState := resolveEventState(req)
	snap := rules.FeatureSnapshot{
		EventType:   string(eventState),
		AmountMinor: req.AmountMinor,
	}

	// 2. Stateless String & Entropy Math (KYC name similarity + synthetic email detection).
	declaredName := req.DeclaredName.Raw()
	accountName := req.AccountName.Raw()
	if declaredName != "" && accountName != "" {
		snap.HasNameComparison = true
		snap.NameSimilarity = mathcore.TokenSortedJaroWinkler(declaredName, accountName)
	}
	if normEmail := privacy.NormalizeEmail(req.Email.Raw()); normEmail != "" {
		snap.EmailEntropy = mathcore.EmailLocalEntropy(normEmail)
	}

	// 3. Stateful Store Lookups (sliding windows + fixed-memory HyperLogLog sketches).
	// Store errors degrade gracefully rather than crashing payment processing.
	if tok.PhoneHash != "" {
		if c, err := p.store.IncrementWindow(ctx, tenantID, "vel:phone:"+tok.PhoneHash, phoneVelocityWindow); err == nil {
			snap.PhoneVelocity1m = c
		}
	}

	entityKey := req.AccountID
	if entityKey == "" {
		entityKey = tok.PhoneHash
	}

	if tok.DeviceHash != "" && entityKey != "" {
		if c, err := p.store.AddUniqueEntity(ctx, tenantID, "dev:accts:"+tok.DeviceHash, entityKey, deviceAccountWindow); err == nil {
			snap.DeviceAccounts24h = c
		}
	}

	if tok.IPSubnet != "" && entityKey != "" {
		if c, err := p.store.AddUniqueEntity(ctx, tenantID, "subnet:ents:"+tok.IPSubnet, entityKey, subnetEntityWindow); err == nil {
			snap.SubnetEntities10m = c
		}
	}

	if tok.DestAccountHash != "" && entityKey != "" {
		if c, err := p.store.AddUniqueEntity(ctx, tenantID, "dest:senders:"+tok.DestAccountHash, entityKey, destAccountFanInWindow); err == nil {
			snap.DestAccountSenders1h = c
		}
	}

	// 4. Atomic Account Behavioral State Update (Log-EWMA + Markov Chain Transition).
	if req.AccountID != "" {
		var (
			zScore      float64
			markovDelta float64
			rapidHop    bool
			dormantOut  bool
		)

		_, err := p.store.UpdateAccountStats(ctx, tenantID, req.AccountID, func(cur markov.AccountStats, exists bool) markov.AccountStats {
			updated := cur

			// Log-EWMA amount anomaly check for monetary events
			if req.AmountMinor > 0 {
				zScore, updated = mathcore.EvaluateAndUpdateEWMA(updated, req.AmountMinor, p.ewmaCfg)
			}

			// Guard against out-of-order / delayed webhooks corrupting Markov state
			if exists && !cur.LastSeen.IsZero() {
				if now.Before(cur.LastSeen) {
					return updated
				}
				tr := p.markovChain.ScoreTransition(cur.LastState, cur.LastSeen, eventState, now)
				markovDelta = tr.LogOddsDelta
				rapidHop = tr.RapidHop
				dormantOut = tr.FromState == markov.StateDormant && tr.ToState == markov.StateCashout
				if !tr.Compressed {
					updated.LastState = eventState
					updated.LastSeen = now
				}
				return updated
			}

			if eventState != markov.StateUnknown {
				updated.LastState = eventState
				updated.LastSeen = now
			}
			return updated
		})
		if err == nil {
			snap.EWMAZScore = zScore
			snap.MarkovLogOdds = markovDelta
			snap.MarkovRapidHop = rapidHop
			snap.IsDormantCashout = dormantOut
		}
	}

	// 5. Optional Consortium ThreatFeed Lookup (strictly bounded timeout).
	if p.threatFeed != nil && ctx.Err() == nil {
		if hashes := tok.ThreatLookupHashes(); len(hashes) > 0 {
			tfCtx, cancel := context.WithTimeout(ctx, p.threatFeedTimeout)
			hits, err := p.threatFeed.LookupBatch(tfCtx, hashes)
			cancel()
			if err == nil && len(hits) > 0 {
				snap.ThreatFeedHit = true
			}
		}
	}

	// 6. Lock-Free Rule Evaluation & Bayesian Scoring.
	evalRes := rs.Evaluate(&snap)
	prob, score := p.bayesianScorer.Score(evalRes.Signals)

	action := markov.ActionAllow
	switch {
	case evalRes.HardBlock:
		action = markov.ActionBlock
		if score < 95 {
			score = 95
		}
		if prob < 0.95 {
			prob = 0.95
		}
	case score >= rs.Thresholds.Block:
		action = markov.ActionBlock
	case score >= rs.Thresholds.Review:
		action = markov.ActionStepUp
	}

	var reasons []string
	if len(evalRes.Signals) > 0 {
		reasons = make([]string, len(evalRes.Signals))
		for i, sig := range evalRes.Signals {
			reasons[i] = sig.Code
		}
	}

	dec := markov.Decision{
		RequestID:        req.RequestID,
		TenantID:         req.TenantID,
		RuleVersion:      evalRes.RuleSetVersion,
		Action:           action,
		EffectiveAction:  action,
		Score:            score,
		FraudProbability: prob,
		Reasons:          reasons,
		Signals:          evalRes.Signals,
		LatencyMs:        float64(p.nowFn().Sub(start).Microseconds()) / 1000.0,
		Timestamp:        now,
	}

	// 7. Defense-in-Depth PII Scrubbing.
	privacy.ScrubDecision(&dec)

	return dec, nil
}

func resolveEventState(req *markov.Request) markov.EventState {
	if req.EventState != markov.StateUnknown {
		return req.EventState
	}
	route := strings.ToLower(req.Route)
	switch {
	case strings.Contains(route, "cashout"), strings.Contains(route, "withdraw"), strings.Contains(route, "transfer"):
		return markov.StateCashout
	case strings.Contains(route, "deposit"), strings.Contains(route, "fund"):
		return markov.StateDeposit
	case strings.Contains(route, "kyc"), strings.Contains(route, "verify"):
		return markov.StateKYCStep
	case strings.Contains(route, "login"), strings.Contains(route, "auth"):
		return markov.StateLogin
	default:
		return markov.StateUnknown
	}
}
