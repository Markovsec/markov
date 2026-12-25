package audit

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// VerifiedEntry holds the validated chain metadata for a single JSONL audit line.
type VerifiedEntry struct {
	Seq       uint64
	PrevHash  string
	EntryHash string
}

// VerifyEntry parses a single JSONL audit line, recomputes its SHA-256 entry_hash
// from the canonical AuditEnvelope payload, and verifies it in constant time.
func VerifyEntry(rawLine []byte) (VerifiedEntry, error) {
	if len(rawLine) == 0 {
		return VerifiedEntry{}, errors.New("empty audit line")
	}

	var env AuditEnvelope
	if err := json.Unmarshal(rawLine, &env); err != nil {
		return VerifiedEntry{}, fmt.Errorf("malformed JSON: %w", err)
	}

	prevHash := strings.ToLower(strings.TrimSpace(env.PrevHash))
	entryHash := strings.ToLower(strings.TrimSpace(env.EntryHash))

	if !isValidSHA256Hex(prevHash) {
		return VerifiedEntry{}, fmt.Errorf("invalid prev_hash %q (expected 64 hex chars)", env.PrevHash)
	}
	if !isValidSHA256Hex(entryHash) {
		return VerifiedEntry{}, fmt.Errorf("invalid entry_hash %q (expected 64 hex chars)", env.EntryHash)
	}

	expected, err := recomputeEntryHash(env)
	if err != nil {
		return VerifiedEntry{}, fmt.Errorf("recompute entry_hash: %w", err)
	}

	if subtle.ConstantTimeCompare([]byte(entryHash), []byte(expected)) != 1 {
		return VerifiedEntry{}, fmt.Errorf("entry_hash mismatch: payload was modified (got %s, want %s)",
			entryHash[:16], expected[:16])
	}

	return VerifiedEntry{
		Seq:       env.Seq,
		PrevHash:  prevHash,
		EntryHash: entryHash,
	}, nil
}

func recomputeEntryHash(env AuditEnvelope) (string, error) {
	env.EntryHash = ""
	canonical, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
