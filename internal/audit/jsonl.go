package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Markovsec/markov/internal/privacy"
	"github.com/Markovsec/markov/pkg/markov"
)

const (
	defaultBufferSize    = 64 * 1024         // 64 KiB write buffer
	defaultFlushInterval = time.Second       // Max durability lag before flush
	defaultMaxFileSize   = 100 * 1024 * 1024 // 100 MiB rotation threshold
	genesisHash          = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ErrSinkClosed = errors.New("audit: jsonl sink is closed")
	ErrEmptyPath  = errors.New("audit: file path is required")
)

// JSONLConfig configures durability, rotation, and tamper-evidence for JSONLSink.
type JSONLConfig struct {
	FilePath      string        // Required path to the active JSONL audit file
	BufferSize    int           // Optional; defaults to 64 KiB
	FlushInterval time.Duration // Optional; defaults to 1s
	MaxFileSize   int64         // Optional; defaults to 100 MiB (0 disables rotation)
	SyncOnFlush   bool          // If true, calls fsync on every periodic flush (stricter durability)
	EnableChain   bool          // If true, links each record with a SHA-256 hash chain
}

// DefaultJSONLConfig returns production-safe defaults for CBN-aligned audit logging.
func DefaultJSONLConfig(filePath string) JSONLConfig {
	return JSONLConfig{
		FilePath:      filePath,
		BufferSize:    defaultBufferSize,
		FlushInterval: defaultFlushInterval,
		MaxFileSize:   defaultMaxFileSize,
		SyncOnFlush:   false,
		EnableChain:   true,
	}
}

// AuditEnvelope wraps a scrubbed markov.Decision with tamper-evident chain metadata.
type AuditEnvelope struct {
	Seq       uint64          `json:"seq"`
	WrittenAt time.Time       `json:"written_at"`
	PrevHash  string          `json:"prev_hash,omitempty"`
	EntryHash string          `json:"entry_hash,omitempty"`
	Decision  markov.Decision `json:"decision"`
}

// JSONLSink is a thread-safe, buffered, rotating, tamper-evident implementation of markov.AuditSink.
type JSONLSink struct {
	cfg JSONLConfig

	mu          sync.Mutex
	file        *os.File
	writer      *bufio.Writer
	currentSize int64
	seq         uint64
	lastHash    string

	closed    atomic.Bool
	closeOnce sync.Once
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// Compile-time check that *JSONLSink implements markov.AuditSink.
var _ markov.AuditSink = (*JSONLSink)(nil)

// NewJSONLSink creates parent directories (0700), opens the audit log (0600),
// resumes chain state if the file already contains entries, and starts the background flush worker.
func NewJSONLSink(cfg JSONLConfig) (*JSONLSink, error) {
	if cfg.FilePath == "" {
		return nil, ErrEmptyPath
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = defaultBufferSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = defaultFlushInterval
	}

	dir := filepath.Dir(cfg.FilePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir %q: %w", dir, err)
	}

	f, size, err := openAuditFile(cfg.FilePath)
	if err != nil {
		return nil, err
	}

	var startSeq uint64
	startHash := genesisHash
	if size > 0 {
		seq, lastHash, err := resumeChainState(cfg.FilePath, cfg.EnableChain)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit: resume chain from %q: %w", cfg.FilePath, err)
		}
		startSeq = seq
		if cfg.EnableChain {
			startHash = lastHash
		}
	}

	s := &JSONLSink{
		cfg:         cfg,
		file:        f,
		writer:      bufio.NewWriterSize(f, cfg.BufferSize),
		currentSize: size,
		seq:         startSeq,
		lastHash:    startHash,
		stopCh:      make(chan struct{}),
	}

	s.wg.Add(1)
	go s.flushLoop()

	return s, nil
}

func openAuditFile(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("audit: open %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("audit: stat %q: %w", path, err)
	}
	return f, info.Size(), nil
}

// Ping verifies the sink is open and its underlying file handle is writable.
func (s *JSONLSink) Ping(ctx context.Context) error {
	if s == nil || s.closed.Load() {
		return ErrSinkClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return ErrSinkClosed
	}
	if _, err := s.file.Stat(); err != nil {
		return fmt.Errorf("audit: file health check failed: %w", err)
	}
	return nil
}

// Write scrubs any residual PII from decision, seals it into a tamper-evident envelope,
// and appends it as a single JSONL line. Rotates the file automatically if MaxFileSize is reached.
func (s *JSONLSink) Write(ctx context.Context, decision markov.Decision) error {
	if s == nil || s.closed.Load() {
		return ErrSinkClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	// Defense-in-depth: guarantee zero raw PII ever reaches disk.
	privacy.ScrubDecision(&decision)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed.Load() || s.file == nil {
		return ErrSinkClosed
	}

	s.seq++
	env := AuditEnvelope{
		Seq:       s.seq,
		WrittenAt: time.Now().UTC(),
		Decision:  decision,
	}

	if s.cfg.EnableChain {
		env.PrevHash = s.lastHash
		payload, err := json.Marshal(env)
		if err != nil {
			return fmt.Errorf("audit: marshal envelope for hash: %w", err)
		}
		sum := sha256.Sum256(payload)
		env.EntryHash = hex.EncodeToString(sum[:])
		s.lastHash = env.EntryHash
	}

	line, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("audit: marshal envelope: %w", err)
	}
	line = append(line, '\n')

	if s.cfg.MaxFileSize > 0 && s.currentSize+int64(len(line)) > s.cfg.MaxFileSize {
		if err := s.rotateLocked(); err != nil {
			return err
		}
	}

	n, err := s.writer.Write(line)
	if err != nil {
		return fmt.Errorf("audit: write line: %w", err)
	}
	s.currentSize += int64(n)
	return nil
}

// Flush forces buffered bytes to the OS file descriptor (and fsyncs if SyncOnFlush is enabled).
func (s *JSONLSink) Flush() error {
	if s == nil || s.closed.Load() {
		return ErrSinkClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked(s.cfg.SyncOnFlush)
}

// Close stops the background flusher, flushes and fsyncs all buffered records, and closes the file.
// Safe to call multiple times or on a nil receiver.
func (s *JSONLSink) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.stopCh)
		s.wg.Wait()

		s.mu.Lock()
		defer s.mu.Unlock()

		if s.writer != nil {
			if err := s.writer.Flush(); err != nil {
				closeErr = err
			}
		}
		if s.file != nil {
			if err := s.file.Sync(); err != nil && closeErr == nil {
				closeErr = err
			}
			if err := s.file.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
			s.file = nil
		}
	})
	return closeErr
}

func (s *JSONLSink) flushLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			s.mu.Lock()
			_ = s.flushLocked(s.cfg.SyncOnFlush)
			s.mu.Unlock()
		case <-s.stopCh:
			return
		}
	}
}

func (s *JSONLSink) flushLocked(syncDisk bool) error {
	if s.writer == nil || s.file == nil {
		return nil
	}
	if err := s.writer.Flush(); err != nil {
		return fmt.Errorf("audit: flush buffer: %w", err)
	}
	if syncDisk {
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("audit: fsync: %w", err)
		}
	}
	return nil
}

func (s *JSONLSink) rotateLocked() error {
	if err := s.flushLocked(true); err != nil {
		return err
	}
	if err := s.file.Close(); err != nil {
		return fmt.Errorf("audit: close before rotate: %w", err)
	}
	s.file = nil

	ext := filepath.Ext(s.cfg.FilePath)
	base := s.cfg.FilePath[:len(s.cfg.FilePath)-len(ext)]
	rotatedPath := fmt.Sprintf("%s.%s%s", base, time.Now().UTC().Format("20060102T150405.000000000Z"), ext)

	if err := os.Rename(s.cfg.FilePath, rotatedPath); err != nil {
		return fmt.Errorf("audit: rotate %q -> %q: %w", s.cfg.FilePath, rotatedPath, err)
	}

	f, size, err := openAuditFile(s.cfg.FilePath)
	if err != nil {
		return err
	}
	s.file = f
	s.writer.Reset(f)
	s.currentSize = size
	return nil
}

// resumeChainState reads the last non-empty JSONL record from an existing audit file
// so container restarts continue the sequence and SHA-256 hash chain without breaks.
func resumeChainState(path string, enableChain bool) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	lastLine, err := readLastNonEmptyLine(f)
	if err != nil {
		return 0, "", err
	}
	if len(lastLine) == 0 {
		return 0, genesisHash, nil
	}

	if enableChain {
		entry, err := VerifyEntry(lastLine)
		if err != nil {
			return 0, "", fmt.Errorf("corrupt tail entry: %w", err)
		}
		return entry.Seq, entry.EntryHash, nil
	}

	var env AuditEnvelope
	if err := json.Unmarshal(lastLine, &env); err != nil {
		return 0, "", fmt.Errorf("malformed tail entry: %w", err)
	}
	return env.Seq, "", nil
}

// readLastNonEmptyLine seeks backward from EOF to extract the final non-empty line
// without scanning the entire file.
func readLastNonEmptyLine(f *os.File) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if size == 0 {
		return nil, nil
	}

	const maxTailBytes = 4 << 20 // 4 MiB ceiling
	const chunkSize = 8192

	var buf []byte
	offset := size

	for offset > 0 && len(buf) < maxTailBytes {
		readLen := int64(chunkSize)
		if offset < readLen {
			readLen = offset
		}
		offset -= readLen

		chunk := make([]byte, readLen)
		if _, err := f.ReadAt(chunk, offset); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		buf = append(chunk, buf...)

		trimmed := bytes.TrimRight(buf, "\r\n \t")
		if len(trimmed) == 0 {
			continue
		}
		if idx := bytes.LastIndexByte(trimmed, '\n'); idx >= 0 {
			return bytes.TrimSpace(trimmed[idx+1:]), nil
		}
		if offset == 0 {
			return bytes.TrimSpace(trimmed), nil
		}
	}

	return nil, errors.New("tail audit line exceeds 4 MiB limit")
}
