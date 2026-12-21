package markov

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Config defines runtime guardrails for the Markov engine.
type Config struct {
	Mode            Mode
	Timeout         time.Duration
	FailOpen        bool
	StepUpThreshold float64
	BlockThreshold  float64
	AuditBufferSize int
	AuditWriteTTL   time.Duration
}

// DefaultConfig returns safe production defaults: Shadow Mode, 15ms hard timeout, fail-open.
func DefaultConfig() Config {
	return Config{
		Mode:            ModeShadow,
		Timeout:         15 * time.Millisecond,
		FailOpen:        true,
		StepUpThreshold: 0.65,
		BlockThreshold:  0.85,
		AuditBufferSize: 4096,
		AuditWriteTTL:   2 * time.Second,
	}
}

// Validate checks that the engine configuration is mathematically and operationally sound.
func (c Config) Validate() error {
	if c.Mode != ModeShadow && c.Mode != ModeEnforce {
		return fmt.Errorf("markov: invalid mode %q", c.Mode)
	}
	if c.Timeout <= 0 {
		return errors.New("markov: timeout must be greater than zero")
	}
	if c.StepUpThreshold <= 0 || c.StepUpThreshold >= 1 {
		return errors.New("markov: step_up_threshold must be between 0 and 1")
	}
	if c.BlockThreshold <= c.StepUpThreshold || c.BlockThreshold > 1 {
		return errors.New("markov: block_threshold must be greater than step_up_threshold and <= 1")
	}
	if c.AuditBufferSize < 0 {
		return errors.New("markov: audit_buffer_size cannot be negative")
	}
	return nil
}

// Engine is the public entry point for running Markov embedded or as a sidecar.
type Engine struct {
	cfg        Config
	store      Store
	threatFeed ThreatFeed
	auditSink  AuditSink
	router     UpstreamRouter
	evaluator  Evaluator

	auditCh       chan Decision
	auditWg       sync.WaitGroup
	droppedAudits atomic.Uint64
	closed        atomic.Bool
	closeOnce     sync.Once
}

// Option configures an Engine instance.
type Option func(*Engine)

func WithConfig(cfg Config) Option {
	return func(e *Engine) {
		e.cfg = cfg
	}
}

func WithMode(mode Mode) Option {
	return func(e *Engine) {
		e.cfg.Mode = mode
	}
}

func WithTimeout(d time.Duration) Option {
	return func(e *Engine) {
		if d > 0 {
			e.cfg.Timeout = d
		}
	}
}

func WithStore(s Store) Option {
	return func(e *Engine) {
		e.store = s
	}
}

func WithThreatFeed(tf ThreatFeed) Option {
	return func(e *Engine) {
		e.threatFeed = tf
	}
}

func WithAuditSink(sink AuditSink) Option {
	return func(e *Engine) {
		e.auditSink = sink
	}
}

func WithUpstreamRouter(r UpstreamRouter) Option {
	return func(e *Engine) {
		e.router = r
	}
}

func WithEvaluator(ev Evaluator) Option {
	return func(e *Engine) {
		e.evaluator = ev
	}
}

// NewEngine initializes a Markov Engine with the provided options and starts
// the bounded background audit worker if an AuditSink is configured.
func NewEngine(opts ...Option) (*Engine, error) {
	e := &Engine{
		cfg: DefaultConfig(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	if e.evaluator == nil {
		return nil, errors.New("markov: evaluator is required")
	}
	if e.cfg.AuditBufferSize == 0 {
		e.cfg.AuditBufferSize = DefaultConfig().AuditBufferSize
	}
	if e.cfg.AuditWriteTTL <= 0 {
		e.cfg.AuditWriteTTL = DefaultConfig().AuditWriteTTL
	}
	if err := e.cfg.Validate(); err != nil {
		return nil, err
	}

	if e.auditSink != nil {
		e.auditCh = make(chan Decision, e.cfg.AuditBufferSize)
		e.auditWg.Add(1)
		go e.auditWorker()
	}

	return e, nil
}

// Evaluate runs a request through the scoring pipeline with input validation,
// a hard timeout, panic recovery (fail-open shield), Shadow Mode handling,
// and bounded non-blocking audit logging.
func (e *Engine) Evaluate(ctx context.Context, req *Request) Decision {
	start := time.Now()

	if err := req.Validate(); err != nil {
		return e.failOpenDecision(req, start, "invalid_request")
	}
	if req.Timestamp.IsZero() {
		req.Timestamp = start.UTC()
	}

	evalCtx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
	defer cancel()

	type result struct {
		decision Decision
		err      error
	}

	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{err: fmt.Errorf("panic recovered: %v", r)}
			}
		}()
		dec, err := e.evaluator.Evaluate(evalCtx, req)
		ch <- result{decision: dec, err: err}
	}()

	var dec Decision
	select {
	case res := <-ch:
		if res.err != nil {
			dec = e.failOpenDecision(req, start, "engine_error")
		} else {
			dec = res.decision
		}
	case <-evalCtx.Done():
		dec = e.failOpenDecision(req, start, "timeout_exceeded")
	}

	dec.RequestID = req.RequestID
	dec.TenantID = req.TenantID
	dec.Mode = e.cfg.Mode
	dec.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	if dec.Timestamp.IsZero() {
		dec.Timestamp = time.Now().UTC()
	}

	// Enforce Shadow Mode: preserve recommended Action for dashboards/logs, but allow traffic.
	if e.cfg.Mode == ModeShadow && dec.Action != ActionAllow && dec.Action != ActionFailOpen {
		dec.EffectiveAction = ActionAllow
		dec.Shadowed = true
	} else if dec.EffectiveAction == "" {
		dec.EffectiveAction = dec.Action
	}

	e.enqueueAudit(dec)

	return dec
}

func (e *Engine) enqueueAudit(dec Decision) {
	if e.auditCh == nil || e.closed.Load() {
		return
	}
	select {
	case e.auditCh <- dec:
	default:
		// Never block the hot path if the audit sink falls behind.
		e.droppedAudits.Add(1)
	}
}

func (e *Engine) auditWorker() {
	defer e.auditWg.Done()
	for dec := range e.auditCh {
		auditCtx, cancel := context.WithTimeout(context.Background(), e.cfg.AuditWriteTTL)
		_ = e.auditSink.Write(auditCtx, dec)
		cancel()
	}
}

func (e *Engine) failOpenDecision(req *Request, start time.Time, reason string) Decision {
	action := ActionFailOpen
	if !e.cfg.FailOpen {
		action = ActionBlock
	}
	var reqID, tenantID string
	if req != nil {
		reqID = req.RequestID
		tenantID = req.TenantID
	}
	return Decision{
		RequestID:       reqID,
		TenantID:        tenantID,
		Action:          action,
		EffectiveAction: action,
		Mode:            e.cfg.Mode,
		Reasons:         []string{reason},
		LatencyMs:       float64(time.Since(start).Microseconds()) / 1000.0,
		Timestamp:       time.Now().UTC(),
	}
}

// Ping checks the health of all attached backing dependencies for /healthz and /readyz probes.
func (e *Engine) Ping(ctx context.Context) error {
	var errs []error
	if e.store != nil {
		if err := e.store.Ping(ctx); err != nil {
			errs = append(errs, fmt.Errorf("store: %w", err))
		}
	}
	if e.threatFeed != nil {
		if err := e.threatFeed.Ping(ctx); err != nil {
			errs = append(errs, fmt.Errorf("threat_feed: %w", err))
		}
	}
	if e.auditSink != nil {
		if err := e.auditSink.Ping(ctx); err != nil {
			errs = append(errs, fmt.Errorf("audit_sink: %w", err))
		}
	}
	return errors.Join(errs...)
}

// DroppedAudits returns the count of audit records dropped due to a full buffer.
func (e *Engine) DroppedAudits() uint64 {
	return e.droppedAudits.Load()
}

// Config returns the active engine configuration.
func (e *Engine) Config() Config {
	return e.cfg
}

// Close gracefully drains queued audit logs and closes all backing resources.
// Safe to call multiple times.
func (e *Engine) Close() error {
	var closeErr error
	e.closeOnce.Do(func() {
		e.closed.Store(true)

		if e.auditCh != nil {
			close(e.auditCh)
			e.auditWg.Wait()
		}

		var errs []error
		if e.auditSink != nil {
			if err := e.auditSink.Close(); err != nil {
				errs = append(errs, fmt.Errorf("audit_sink: %w", err))
			}
		}
		if e.threatFeed != nil {
			if err := e.threatFeed.Close(); err != nil {
				errs = append(errs, fmt.Errorf("threat_feed: %w", err))
			}
		}
		if e.store != nil {
			if err := e.store.Close(); err != nil {
				errs = append(errs, fmt.Errorf("store: %w", err))
			}
		}
		closeErr = errors.Join(errs...)
	})
	return closeErr
}
