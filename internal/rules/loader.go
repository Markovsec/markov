package rules

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/Markovsec/markov/pkg/markov"
	"gopkg.in/yaml.v3"
)

const (
	maxRulesYAMLBytes = 1 << 20 // 1 MiB ceiling against oversized configs / YAML bombs
	maxCompiledRules  = 512     // Latency guardrail for O(R) hot-path evaluation
	maxAbsLogOdds     = 20.0    // Prevents typo weights (e.g. 250 instead of 2.5)
)

//go:embed default_rules.yaml
var defaultRulesYAML []byte

// ThresholdConfig defines score boundaries for REVIEW and BLOCK actions.
type ThresholdConfig struct {
	Review int `yaml:"review"`
	Block  int `yaml:"block"`
}

// RuleConfig is the declarative YAML representation of a single fraud rule.
type RuleConfig struct {
	ID           string              `yaml:"id"`
	Name         string              `yaml:"name"`
	Enabled      bool                `yaml:"enabled"`
	Family       markov.SignalFamily `yaml:"family"`
	Field        string              `yaml:"field"`
	Operator     string              `yaml:"operator"`
	Threshold    float64             `yaml:"threshold"`
	LogOddsDelta float64             `yaml:"log_odds_delta"`
	HardBlock    bool                `yaml:"hard_block"`
	EventTypes   []string            `yaml:"event_types,omitempty"`
	Description  string              `yaml:"description"`
}

// RuleSetConfig is the top-level YAML document.
type RuleSetConfig struct {
	Version    string          `yaml:"version"`
	Thresholds ThresholdConfig `yaml:"thresholds"`
	Rules      []RuleConfig    `yaml:"rules"`
}

// fieldID is an integer opcode for zero-allocation feature lookup during evaluation.
type fieldID uint8

const (
	fieldInvalid fieldID = iota
	fieldThreatFeedHit
	fieldNameSimilarity
	fieldDestAccountSenders1h
	fieldPhoneVelocity1m
	fieldEWMAZScore
	fieldDeviceAccounts24h
	fieldSubnetEntities10m
	fieldEmailEntropy
	fieldMarkovRapidHop
	fieldIsDormantCashout
	fieldAmountMinor
	fieldMarkovLogOdds
)

var fieldRegistry = map[string]fieldID{
	"threat_feed_hit":         fieldThreatFeedHit,
	"name_similarity":         fieldNameSimilarity,
	"dest_account_senders_1h": fieldDestAccountSenders1h,
	"phone_velocity_1m":       fieldPhoneVelocity1m,
	"ewma_zscore":             fieldEWMAZScore,
	"device_accounts_24h":     fieldDeviceAccounts24h,
	"subnet_entities_10m":     fieldSubnetEntities10m,
	"email_entropy":           fieldEmailEntropy,
	"markov_rapid_hop":        fieldMarkovRapidHop,
	"is_dormant_cashout":      fieldIsDormantCashout,
	"amount_minor":            fieldAmountMinor,
	"markov_log_odds":         fieldMarkovLogOdds,
}

type opID uint8

const (
	opInvalid opID = iota
	opGT
	opGTE
	opLT
	opLTE
	opEQ
	opNEQ
)

var opRegistry = map[string]opID{
	"gt":  opGT,
	"gte": opGTE,
	"lt":  opLT,
	"lte": opLTE,
	"eq":  opEQ,
	"neq": opNEQ,
}

type compiledRule struct {
	id           string
	family       markov.SignalFamily
	field        fieldID
	op           opID
	threshold    float64
	logOddsDelta float64
	hardBlock    bool
	eventFilter  map[string]struct{}
	description  string
}

// CompiledRuleSet is an immutable, pre-validated rule engine snapshot.
// Safe for lock-free concurrent reads and atomic pointer swaps on SIGHUP reload.
type CompiledRuleSet struct {
	Version    string
	Checksum   string // SHA-256 hex digest of source YAML for audit traceability
	Thresholds ThresholdConfig
	rules      []compiledRule
}

// RuleCount returns the number of active compiled rules in the snapshot.
func (rs *CompiledRuleSet) RuleCount() int {
	if rs == nil {
		return 0
	}
	return len(rs.rules)
}

// LoadDefault compiles the embedded Nigeria Pack default_rules.yaml.
func LoadDefault() (*CompiledRuleSet, error) {
	return LoadFromBytes(defaultRulesYAML)
}

// LoadFromFile reads and compiles a custom YAML ruleset from disk with a 1 MiB size cap.
func LoadFromFile(path string) (*CompiledRuleSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("rules: open %q: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxRulesYAMLBytes+1))
	if err != nil {
		return nil, fmt.Errorf("rules: read %q: %w", path, err)
	}
	if len(data) > maxRulesYAMLBytes {
		return nil, fmt.Errorf("rules: file %q exceeds %d byte limit", path, maxRulesYAMLBytes)
	}
	return LoadFromBytes(data)
}

// LoadFromBytes parses, strictly validates, and compiles a YAML ruleset.
func LoadFromBytes(data []byte) (*CompiledRuleSet, error) {
	if len(data) == 0 {
		return nil, errors.New("rules: empty YAML payload")
	}
	if len(data) > maxRulesYAMLBytes {
		return nil, fmt.Errorf("rules: YAML payload exceeds %d byte limit", maxRulesYAMLBytes)
	}

	var cfg RuleSetConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // Reject typos in YAML keys at load time
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("rules: parse yaml: %w", err)
	}

	// Reject unexpected trailing YAML documents so split configs never fail silently.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("rules: multiple YAML documents are not supported")
	}

	sum := sha256.Sum256(data)
	return compile(&cfg, hex.EncodeToString(sum[:]))
}

func compile(cfg *RuleSetConfig, checksum string) (*CompiledRuleSet, error) {
	version := strings.TrimSpace(cfg.Version)
	if version == "" {
		return nil, errors.New("rules: version is required")
	}
	if cfg.Thresholds.Review <= 0 || cfg.Thresholds.Block <= 0 ||
		cfg.Thresholds.Review >= cfg.Thresholds.Block || cfg.Thresholds.Block > 100 {
		return nil, fmt.Errorf("rules: invalid thresholds (review=%d, block=%d)",
			cfg.Thresholds.Review, cfg.Thresholds.Block)
	}
	if len(cfg.Rules) > maxCompiledRules {
		return nil, fmt.Errorf("rules: rule count %d exceeds maximum %d", len(cfg.Rules), maxCompiledRules)
	}

	seenIDs := make(map[string]struct{}, len(cfg.Rules))
	compiled := make([]compiledRule, 0, len(cfg.Rules))

	for i, rc := range cfg.Rules {
		id := strings.TrimSpace(rc.ID)
		if id == "" {
			return nil, fmt.Errorf("rules: rule[%d] missing id", i)
		}
		if _, dup := seenIDs[id]; dup {
			return nil, fmt.Errorf("rules: duplicate rule id %q", id)
		}
		seenIDs[id] = struct{}{}

		// Validate every rule (even disabled ones) so flipping enabled=true later cannot fail.
		if !isValidFamily(rc.Family) {
			return nil, fmt.Errorf("rules: rule %q has invalid family %q", id, rc.Family)
		}

		fid, ok := fieldRegistry[strings.TrimSpace(rc.Field)]
		if !ok {
			return nil, fmt.Errorf("rules: rule %q references unknown field %q", id, rc.Field)
		}

		oid, ok := opRegistry[strings.ToLower(strings.TrimSpace(rc.Operator))]
		if !ok {
			return nil, fmt.Errorf("rules: rule %q has unknown operator %q", id, rc.Operator)
		}

		if math.IsNaN(rc.Threshold) || math.IsInf(rc.Threshold, 0) {
			return nil, fmt.Errorf("rules: rule %q has non-finite threshold", id)
		}
		if math.IsNaN(rc.LogOddsDelta) || math.IsInf(rc.LogOddsDelta, 0) || math.Abs(rc.LogOddsDelta) > maxAbsLogOdds {
			return nil, fmt.Errorf("rules: rule %q has out-of-range log_odds_delta %.4f", id, rc.LogOddsDelta)
		}

		var evFilter map[string]struct{}
		if len(rc.EventTypes) > 0 {
			evFilter = make(map[string]struct{}, len(rc.EventTypes))
			for _, et := range rc.EventTypes {
				norm := strings.ToUpper(strings.TrimSpace(et))
				if norm == "" {
					return nil, fmt.Errorf("rules: rule %q contains empty event_type", id)
				}
				evFilter[norm] = struct{}{}
			}
		}

		if !rc.Enabled {
			continue
		}

		desc := strings.TrimSpace(rc.Description)
		if desc == "" {
			desc = id
		}

		compiled = append(compiled, compiledRule{
			id:           id,
			family:       rc.Family,
			field:        fid,
			op:           oid,
			threshold:    rc.Threshold,
			logOddsDelta: rc.LogOddsDelta,
			hardBlock:    rc.HardBlock,
			eventFilter:  evFilter,
			description:  desc,
		})
	}

	return &CompiledRuleSet{
		Version:    version,
		Checksum:   checksum,
		Thresholds: cfg.Thresholds,
		rules:      compiled,
	}, nil
}

func isValidFamily(f markov.SignalFamily) bool {
	switch f {
	case markov.FamilyIdentity, markov.FamilyVelocity, markov.FamilyDeviceNetwork, markov.FamilySequence:
		return true
	default:
		return false
	}
}
