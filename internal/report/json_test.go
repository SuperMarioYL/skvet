package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SuperMarioYL/skvet/internal/score"
)

// TestJSON_ZeroBundlesEmitsEmptyVerdicts guards the machine-readable schema: a
// zero-bundle scan used to serialize "verdicts": null because Result.Verdicts
// stayed nil, while every other collection emitted [] and the shipped demo
// consumer iterates report["verdicts"] (TypeError on null). A zero-bundle scan
// must emit a JSON array, keep bundles 0 / overall NONE, and one-bundle scans
// keep their arrays.
func TestJSON_ZeroBundlesEmitsEmptyVerdicts(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, Result{Source: "./empty", Bundles: 0, Overall: score.Overall(nil), Verdicts: nil}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(raw["verdicts"])); got != "[]" {
		t.Fatalf("zero-bundle scan must emit \"verdicts\": [], got %s\n%s", got, out)
	}
	if got := strings.TrimSpace(string(raw["bundles"])); got != "0" {
		t.Fatalf("zero-bundle scan must keep bundles 0, got %s", got)
	}
	if got := strings.TrimSpace(string(raw["overall"])); got != `"NONE"` {
		t.Fatalf("zero-bundle scan must keep overall NONE, got %s", got)
	}

	// Consumer-style iteration over the decoded array works.
	var decoded struct {
		Verdicts []json.RawMessage `json:"verdicts"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Verdicts == nil {
		t.Fatal("decoded verdicts must be an empty array, not null")
	}
	for range decoded.Verdicts {
	}

	// A one-bundle scan with no findings keeps findings/top_findings as [].
	var oneBuf bytes.Buffer
	v := score.Verdict{BundlePath: ".", Level: score.LevelLow}
	if err := JSON(&oneBuf, Result{Source: "./x", Bundles: 1, Overall: score.LevelLow, Verdicts: []score.Verdict{v}}); err != nil {
		t.Fatal(err)
	}
	var one map[string]json.RawMessage
	if err := json.Unmarshal(oneBuf.Bytes(), &one); err != nil {
		t.Fatal(err)
	}
	var verdicts []map[string]json.RawMessage
	if err := json.Unmarshal(one["verdicts"], &verdicts); err != nil {
		t.Fatal(err)
	}
	if len(verdicts) != 1 {
		t.Fatalf("expected one verdict, got %d", len(verdicts))
	}
	for _, field := range []string{"findings", "top_findings"} {
		if got := strings.TrimSpace(string(verdicts[0][field])); got != "[]" {
			t.Fatalf("verdict %s must be [], got %s", field, got)
		}
	}
}
