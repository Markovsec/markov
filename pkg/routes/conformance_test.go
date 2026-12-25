package routes

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type conformanceSuite struct {
	SchemaVersion      string              `json:"schema_version"`
	Manifest           conformanceManifest `json:"manifest"`
	RouteMatchingCases []routeMatchingCase `json:"route_matching_cases"`
}

type conformanceManifest struct {
	SchemaVersion       string             `json:"schema_version"`
	Mode                string             `json:"mode"`
	DefaultTimeoutMs    int                `json:"default_timeout_ms"`
	DefaultMaxBodyBytes int                `json:"default_max_body_bytes"`
	Routes              []conformanceRoute `json:"routes"`
}

type conformanceRoute struct {
	ID             string            `json:"id"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	EventState     string            `json:"event_state"`
	Mode           string            `json:"mode"`
	EstCostMinor   int64             `json:"est_cost_minor"`
	Currency       string            `json:"currency"`
	OnBlockStatus  int               `json:"on_block_status"`
	OnStepUpStatus int               `json:"on_step_up_status"`
	MaxBodyBytes   int               `json:"max_body_bytes"`
	Fields         map[string]string `json:"fields"`
}

type routeMatchingCase struct {
	Name            string            `json:"name"`
	Method          string            `json:"method"`
	RawPath         string            `json:"raw_path"`
	ExpectedMatched bool              `json:"expected_matched"`
	ExpectedRouteID string            `json:"expected_route_id"`
	ExpectedParams  map[string]string `json:"expected_params"`
}

func TestConformance_RouteMatching(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "testdata", "conformance.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read %s: %v", fixturePath, err)
	}

	var suite conformanceSuite
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatalf("unmarshal conformance.json: %v", err)
	}
	if len(suite.RouteMatchingCases) == 0 {
		t.Fatal("conformance.json has no route_matching_cases")
	}

	cfgPath := writeConformanceYAML(t, suite.Manifest)
	reg, err := LoadFromFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFromFile(%s): %v", cfgPath, err)
	}

	for _, tc := range suite.RouteMatchingCases {
		t.Run(tc.Name, func(t *testing.T) {
			route, params, ok := reg.Match(tc.Method, tc.RawPath)
			if ok != tc.ExpectedMatched {
				t.Fatalf("Match(%q, %q) matched=%v, want %v", tc.Method, tc.RawPath, ok, tc.ExpectedMatched)
			}
			if !tc.ExpectedMatched {
				return
			}

			if route.ID != tc.ExpectedRouteID {
				t.Errorf("Match(%q, %q) route_id=%q, want %q", tc.Method, tc.RawPath, route.ID, tc.ExpectedRouteID)
			}

			if len(tc.ExpectedParams) == 0 {
				if len(params) != 0 {
					t.Errorf("Match(%q, %q) params=%v, want empty", tc.Method, tc.RawPath, params)
				}
				return
			}
			if !reflect.DeepEqual(params, tc.ExpectedParams) {
				t.Errorf("Match(%q, %q) params=%v, want %v", tc.Method, tc.RawPath, params, tc.ExpectedParams)
			}
		})
	}
}

func writeConformanceYAML(t *testing.T, m conformanceManifest) string {
	t.Helper()

	var b strings.Builder
	fmt.Fprintf(&b, "schema_version: %q\n", m.SchemaVersion)
	fmt.Fprintf(&b, "mode: %q\n", m.Mode)
	if m.DefaultTimeoutMs > 0 {
		fmt.Fprintf(&b, "default_timeout_ms: %d\n", m.DefaultTimeoutMs)
	}
	if m.DefaultMaxBodyBytes > 0 {
		fmt.Fprintf(&b, "default_max_body_bytes: %d\n", m.DefaultMaxBodyBytes)
	}
	b.WriteString("routes:\n")

	for _, r := range m.Routes {
		fmt.Fprintf(&b, "  - id: %q\n", r.ID)
		fmt.Fprintf(&b, "    match: %q\n", r.Method+" "+r.Path)
		fmt.Fprintf(&b, "    event_state: %q\n", r.EventState)
		if r.Mode != "" {
			fmt.Fprintf(&b, "    mode: %q\n", r.Mode)
		}
		if r.EstCostMinor > 0 {
			fmt.Fprintf(&b, "    est_cost_minor: %d\n", r.EstCostMinor)
		}
		if r.Currency != "" {
			fmt.Fprintf(&b, "    currency: %q\n", r.Currency)
		}
		if r.OnBlockStatus > 0 {
			fmt.Fprintf(&b, "    on_block_status: %d\n", r.OnBlockStatus)
		}
		if r.OnStepUpStatus > 0 {
			fmt.Fprintf(&b, "    on_step_up_status: %d\n", r.OnStepUpStatus)
		}
		if r.MaxBodyBytes > 0 {
			fmt.Fprintf(&b, "    max_body_bytes: %d\n", r.MaxBodyBytes)
		}
		if len(r.Fields) > 0 {
			b.WriteString("    fields:\n")
			for k, v := range r.Fields {
				fmt.Fprintf(&b, "      %s: %q\n", k, v)
			}
		}
	}

	outPath := filepath.Join(t.TempDir(), "markov.yaml")
	if err := os.WriteFile(outPath, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write temp markov.yaml: %v", err)
	}
	return outPath
}
