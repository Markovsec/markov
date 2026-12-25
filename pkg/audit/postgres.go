package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Individual DDL statements avoid multi-statement issues under PgBouncer transaction pooling.
// Uses TEXT + CHECK constraints instead of CHAR(n) to prevent space-padding corruption.
var pgAuditDDL = []string{
	`CREATE TABLE IF NOT EXISTS markov_audit_log (
		seq              BIGINT PRIMARY KEY CHECK (seq >= 1),
		written_at       TIMESTAMPTZ NOT NULL,
		prev_hash        TEXT NOT NULL CHECK (length(prev_hash) = 64),
		entry_hash       TEXT NOT NULL CHECK (length(entry_hash) = 64),
		request_id       TEXT NOT NULL,
		route_id         TEXT NOT NULL DEFAULT '',
		action           TEXT NOT NULL,
		effective_action TEXT NOT NULL,
		score            INTEGER NOT NULL,
		est_cost_minor   BIGINT NOT NULL DEFAULT 0 CHECK (est_cost_minor >= 0),
		currency         TEXT NOT NULL DEFAULT '' CHECK (currency = '' OR length(currency) = 3),
		decision_json    JSONB NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_markov_audit_written_at ON markov_audit_log (written_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_markov_audit_route_action ON markov_audit_log (route_id, effective_action)`,
}

var pgCopyColumns = []string{
	"seq", "written_at", "prev_hash", "entry_hash",
	"request_id", "route_id", "action", "effective_action",
	"score", "est_cost_minor", "currency", "decision_json",
}

// PostgresConfig configures the batched PostgreSQL 16+ AuditSink.
type PostgresConfig struct {
	Pool          *pgxpool.Pool
	BufferSize    int           // Defaults to 4096
	BatchSize     int           // Defaults to 256
	FlushInterval time.Duration // Defaults to 500ms
	WriteTimeout  time.Duration // Defaults to 5s per CopyFrom attempt
	MaxRetries    int           // Defaults to 2 retries on transient CopyFrom errors
	Logger        *slog.Logger
}

// PostgresSink batches hash-chained audit records into PostgreSQL via pgx.CopyFrom.
// It is safe for concurrent use by multiple goroutines.
type PostgresSink struct {
	pool          *pgxpool.Pool
	ch            chan DecisionRecord
	batchSize     int
	flushInterval time.Duration
	writeTimeout  time.Duration
	maxRetries    int
	logger        *slog.Logger

	// Protects closed flag against concurrent Write/Close to prevent send-on-closed-channel panics.
	closeMu sync.RWMutex
	closed  bool

	// Owned exclusively by runLoop after NewPostgresSink starts.
	seq      uint64
	prevHash string

	wg           sync.WaitGroup
	writtenTotal atomic.Uint64
	droppedTotal atomic.Uint64
	errorsTotal  atomic.Uint64
	lastSeq      atomic.Uint64
}

// NewPostgresSink ensures the audit table exists, validates and resumes the hash chain
// from the highest seq in Postgres, and starts the background CopyFrom batch writer.
func NewPostgresSink(ctx context.Context, cfg PostgresConfig) (*PostgresSink, error) {
	if cfg.Pool == nil {
		return nil, errors.New("audit: pgxpool.Pool is required")
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = 4096
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 256
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 500 * time.Millisecond
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 5 * time.Second
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	} else if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 2
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	for _, stmt := range pgAuditDDL {
		if _, err := cfg.Pool.Exec(ctx, stmt); err != nil {
			return nil, fmt.Errorf("audit: ensure schema: %w", err)
		}
	}

	seq, prevHash, err := resumeChainFromPostgres(ctx, cfg.Pool)
	if err != nil {
		return nil, err
	}

	s := &PostgresSink{
		pool:          cfg.Pool,
		ch:            make(chan DecisionRecord, cfg.BufferSize),
		batchSize:     cfg.BatchSize,
		flushInterval: cfg.FlushInterval,
		writeTimeout:  cfg.WriteTimeout,
		maxRetries:    cfg.MaxRetries,
		logger:        cfg.Logger,
		seq:           seq,
		prevHash:      prevHash,
	}
	s.lastSeq.Store(seq)

	s.wg.Add(1)
	go s.runLoop()
	return s, nil
}

// Write validates and enqueues a decision non-blockingly so audit I/O never stalls request evaluation.
func (s *PostgresSink) Write(ctx context.Context, decision DecisionRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateDecision(&decision); err != nil {
		s.errorsTotal.Add(1)
		return err
	}

	s.closeMu.RLock()
	defer s.closeMu.RUnlock()

	if s.closed {
		return ErrSinkClosed
	}

	select {
	case s.ch <- decision:
		return nil
	default:
		s.droppedTotal.Add(1)
		s.logger.Warn("postgres audit buffer full, dropping record",
			"request_id", decision.RequestID,
			"dropped_total", s.droppedTotal.Load(),
		)
		return nil
	}
}

// Ping verifies PostgreSQL connectivity for /readyz probes without mutating the chain.
func (s *PostgresSink) Ping(ctx context.Context) error {
	s.closeMu.RLock()
	closed := s.closed
	s.closeMu.RUnlock()
	if closed {
		return ErrSinkClosed
	}
	return s.pool.Ping(ctx)
}

// Stats returns a lock-free snapshot of PostgresSink operational counters.
func (s *PostgresSink) Stats() Stats {
	return Stats{
		Backend:      "postgres",
		WrittenTotal: s.writtenTotal.Load(),
		DroppedTotal: s.droppedTotal.Load(),
		ErrorsTotal:  s.errorsTotal.Load(),
		QueueDepth:   len(s.ch),
		LastSeq:      s.lastSeq.Load(),
	}
}

// Close stops accepting new writes, flushes all buffered audit records to PostgreSQL,
// and waits for the background writer to exit. Safe to call multiple times.
func (s *PostgresSink) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	close(s.ch)
	s.closeMu.Unlock()

	s.wg.Wait()
	return nil
}

func (s *PostgresSink) runLoop() {
	defer s.wg.Done()

	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()

	batch := make([][]any, 0, s.batchSize)
	batchStartSeq := s.seq
	batchStartPrevHash := s.prevHash

	flush := func() {
		if len(batch) == 0 {
			return
		}

		var (
			n   int64
			err error
		)
		for attempt := 0; attempt <= s.maxRetries; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
			}
			n, err = s.copyBatch(batch)
			if err == nil {
				break
			}
		}

		if err != nil {
			// Roll back in-memory chain state so the next successful batch stays contiguous in Postgres.
			s.errorsTotal.Add(1)
			s.droppedTotal.Add(uint64(len(batch)))
			s.seq = batchStartSeq
			s.prevHash = batchStartPrevHash
			s.logger.Error("postgres audit CopyFrom failed; rolled back batch chain state",
				"batch_size", len(batch),
				"rolled_back_to_seq", batchStartSeq,
				"error", err.Error(),
			)
		} else {
			s.writtenTotal.Add(uint64(n))
			s.lastSeq.Store(s.seq)
			batchStartSeq = s.seq
			batchStartPrevHash = s.prevHash
		}

		clear(batch)
		batch = batch[:0]
	}

	for {
		select {
		case dec, ok := <-s.ch:
			if !ok {
				flush()
				return
			}
			nextSeq := s.seq + 1
			env, decBytes, err := SealEnvelope(nextSeq, s.prevHash, dec)
			if err != nil {
				s.errorsTotal.Add(1)
				s.logger.Error("audit seal failed", "request_id", dec.RequestID, "error", err.Error())
				continue
			}
			s.seq = nextSeq
			s.prevHash = env.EntryHash

			batch = append(batch, []any{
				int64(env.Seq),
				env.WrittenAt,
				env.PrevHash,
				env.EntryHash,
				dec.RequestID,
				dec.RouteID,
				dec.Action,
				dec.EffectiveAction,
				dec.Score,
				dec.EstCostMinor,
				dec.Currency,
				decBytes,
			})

			if len(batch) >= s.batchSize {
				flush()
			}

		case <-ticker.C:
			flush()
		}
	}
}

func (s *PostgresSink) copyBatch(rows [][]any) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.writeTimeout)
	defer cancel()

	return s.pool.CopyFrom(
		ctx,
		pgx.Identifier{"markov_audit_log"},
		pgCopyColumns,
		pgx.CopyFromRows(rows),
	)
}

func resumeChainFromPostgres(ctx context.Context, pool *pgxpool.Pool) (uint64, string, error) {
	var (
		seq          int64
		writtenAt    time.Time
		prevHash     string
		entryHash    string
		decisionJSON []byte
	)

	row := pool.QueryRow(ctx, `
		SELECT seq, written_at, prev_hash, entry_hash, decision_json
		FROM markov_audit_log
		ORDER BY seq DESC
		LIMIT 1
	`)
	if err := row.Scan(&seq, &writtenAt, &prevHash, &entryHash, &decisionJSON); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, GenesisHash, nil
		}
		return 0, "", fmt.Errorf("audit: resume chain from postgres: %w", err)
	}
	if seq <= 0 || !IsValidSHA256Hex(entryHash) || !IsValidSHA256Hex(prevHash) {
		return 0, "", fmt.Errorf("%w: corrupted tail in markov_audit_log at seq=%d", ErrInvalidHash, seq)
	}

	var dec DecisionRecord
	if err := json.Unmarshal(decisionJSON, &dec); err != nil {
		return 0, "", fmt.Errorf("audit: unmarshal tail decision_json at seq=%d: %w", seq, err)
	}
	env := Envelope{
		Seq:       uint64(seq),
		WrittenAt: writtenAt.UTC(),
		PrevHash:  prevHash,
		EntryHash: entryHash,
		Decision:  dec,
	}
	if err := VerifyEnvelope(env, uint64(seq), prevHash); err != nil {
		return 0, "", fmt.Errorf("audit: postgres tail integrity check failed: %w", err)
	}

	return uint64(seq), entryHash, nil
}

// VerifyPostgresChain streams all rows from markov_audit_log in ascending seq order
// and verifies sequence continuity, prev_hash linkage, and SHA-256 entry_hash integrity.
func VerifyPostgresChain(ctx context.Context, pool *pgxpool.Pool) (uint64, error) {
	rows, err := pool.Query(ctx, `
		SELECT seq, written_at, prev_hash, entry_hash, decision_json
		FROM markov_audit_log
		ORDER BY seq ASC
	`)
	if err != nil {
		return 0, fmt.Errorf("audit: query postgres chain: %w", err)
	}
	defer rows.Close()

	var (
		expectedSeq  uint64 = 1
		expectedPrev        = GenesisHash
		count        uint64
	)

	for rows.Next() {
		var (
			seq          int64
			writtenAt    time.Time
			prevHash     string
			entryHash    string
			decisionJSON []byte
		)
		if err := rows.Scan(&seq, &writtenAt, &prevHash, &entryHash, &decisionJSON); err != nil {
			return count, fmt.Errorf("audit: scan row at seq %d: %w", expectedSeq, err)
		}
		var dec DecisionRecord
		if err := json.Unmarshal(decisionJSON, &dec); err != nil {
			return count, fmt.Errorf("audit: unmarshal decision_json at seq %d: %w", seq, err)
		}
		env := Envelope{
			Seq:       uint64(seq),
			WrittenAt: writtenAt.UTC(),
			PrevHash:  prevHash,
			EntryHash: entryHash,
			Decision:  dec,
		}
		if err := VerifyEnvelope(env, expectedSeq, expectedPrev); err != nil {
			return count, err
		}
		expectedPrev = env.EntryHash
		expectedSeq++
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("audit: iterate postgres chain: %w", err)
	}
	return count, nil
}
