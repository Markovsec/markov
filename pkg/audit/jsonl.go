package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// JSONLConfig configures the append-only hash-chained JSONL file sink.
type JSONLConfig struct {
	Path        string // Required file path (parent directories are created automatically)
	SyncOnWrite bool   // If true, fsyncs after every Write (strict durability, lower throughput)
	FileMode    os.FileMode
}

// JSONLSink appends hash-chained audit envelopes to a local JSONL file.
// It is safe for concurrent use by multiple goroutines.
type JSONLSink struct {
	mu          sync.Mutex
	path        string
	file        *os.File
	syncOnWrite bool
	closed      bool
	seq         uint64
	prevHash    string

	writtenTotal atomic.Uint64
	errorsTotal  atomic.Uint64
	lastSeq      atomic.Uint64
}

// NewJSONLSink opens or creates the JSONL file at path with default settings
// and resumes the hash chain from the last valid envelope.
func NewJSONLSink(path string) (*JSONLSink, error) {
	return NewJSONLSinkWithConfig(JSONLConfig{Path: path})
}

// NewJSONLSinkWithConfig opens or creates the configured JSONL file and resumes the hash chain.
func NewJSONLSinkWithConfig(cfg JSONLConfig) (*JSONLSink, error) {
	if cfg.Path == "" {
		return nil, errors.New("audit: jsonl path is required")
	}
	if cfg.FileMode == 0 {
		cfg.FileMode = 0o600
	}

	dir := filepath.Dir(cfg.Path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("audit: create parent dir %q: %w", dir, err)
		}
	}

	seq, prevHash, err := resumeChainFromFile(cfg.Path)
	if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(cfg.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, cfg.FileMode)
	if err != nil {
		return nil, fmt.Errorf("audit: open jsonl %q: %w", cfg.Path, err)
	}

	s := &JSONLSink{
		path:        cfg.Path,
		file:        f,
		syncOnWrite: cfg.SyncOnWrite,
		seq:         seq,
		prevHash:    prevHash,
	}
	s.lastSeq.Store(seq)
	return s, nil
}

// Write validates, seals, and appends a hash-chained audit envelope to the JSONL file.
func (s *JSONLSink) Write(ctx context.Context, decision DecisionRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.file == nil {
		return ErrSinkClosed
	}

	nextSeq := s.seq + 1
	env, _, err := SealEnvelope(nextSeq, s.prevHash, decision)
	if err != nil {
		s.errorsTotal.Add(1)
		return err
	}

	line, err := json.Marshal(env)
	if err != nil {
		s.errorsTotal.Add(1)
		return fmt.Errorf("audit: marshal envelope: %w", err)
	}
	line = append(line, '\n')

	if _, err := s.file.Write(line); err != nil {
		s.errorsTotal.Add(1)
		return fmt.Errorf("audit: write jsonl: %w", err)
	}
	if s.syncOnWrite {
		if err := s.file.Sync(); err != nil {
			s.errorsTotal.Add(1)
			return fmt.Errorf("audit: sync jsonl: %w", err)
		}
	}

	s.seq = nextSeq
	s.prevHash = env.EntryHash
	s.writtenTotal.Add(1)
	s.lastSeq.Store(nextSeq)
	return nil
}

// Ping verifies the underlying file descriptor is open and stat-able for /readyz probes.
func (s *JSONLSink) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.file == nil {
		return ErrSinkClosed
	}
	if _, err := s.file.Stat(); err != nil {
		return fmt.Errorf("audit: stat jsonl: %w", err)
	}
	return nil
}

// Stats returns a lock-free snapshot of JSONLSink operational counters.
func (s *JSONLSink) Stats() Stats {
	return Stats{
		Backend:      "jsonl",
		WrittenTotal: s.writtenTotal.Load(),
		ErrorsTotal:  s.errorsTotal.Load(),
		LastSeq:      s.lastSeq.Load(),
	}
}

// Close syncs and closes the underlying file. Safe to call multiple times.
func (s *JSONLSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.file == nil {
		s.closed = true
		return nil
	}
	s.closed = true

	syncErr := s.file.Sync()
	closeErr := s.file.Close()
	s.file = nil
	return errors.Join(syncErr, closeErr)
}

// VerifyJSONLFile streams an entire JSONL audit file from GenesisHash and verifies
// sequence continuity, prev_hash linkage, and SHA-256 entry_hash integrity on every line.
func VerifyJSONLFile(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("audit: open jsonl for verify: %w", err)
	}
	defer f.Close()

	var (
		expectedSeq  uint64 = 1
		expectedPrev        = GenesisHash
		count        uint64
	)

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var env Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return count, fmt.Errorf("audit: parse envelope at seq %d: %w", expectedSeq, err)
		}
		if err := VerifyEnvelope(env, expectedSeq, expectedPrev); err != nil {
			return count, err
		}
		expectedPrev = env.EntryHash
		expectedSeq++
		count++
	}
	if err := sc.Err(); err != nil {
		return count, fmt.Errorf("audit: scan jsonl: %w", err)
	}
	return count, nil
}

func resumeChainFromFile(path string) (uint64, string, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, GenesisHash, nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("audit: read existing jsonl: %w", err)
	}
	defer f.Close()

	var lastLine []byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		trimmed := bytes.TrimSpace(sc.Bytes())
		if len(trimmed) > 0 {
			lastLine = append(lastLine[:0], trimmed...)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, "", fmt.Errorf("audit: scan existing jsonl: %w", err)
	}
	if len(lastLine) == 0 {
		return 0, GenesisHash, nil
	}

	var env Envelope
	if err := json.Unmarshal(lastLine, &env); err != nil {
		return 0, "", fmt.Errorf("audit: parse last envelope: %w", err)
	}
	if env.Seq == 0 {
		return 0, "", fmt.Errorf("%w: last envelope has seq=0", ErrInvalidRecord)
	}
	if !IsValidSHA256Hex(env.EntryHash) || !IsValidSHA256Hex(env.PrevHash) {
		return 0, "", fmt.Errorf("%w: corrupted tail in %q", ErrInvalidHash, path)
	}
	// Verify the tail envelope's own hash so a partial crash write cannot silently poison the chain.
	if err := VerifyEnvelope(env, env.Seq, env.PrevHash); err != nil {
		return 0, "", fmt.Errorf("audit: tail integrity check failed: %w", err)
	}
	return env.Seq, env.EntryHash, nil
}
