package report

import (
	"encoding/json"
	"io"

	"github.com/SuperMarioYL/skvet/internal/rules"
	"github.com/SuperMarioYL/skvet/internal/score"
)

// JSON writes the scan result as indented, machine-readable JSON to w. Used by
// `skvet scan --json` so the same verdict can pipe into other tooling.
func JSON(w io.Writer, r Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(normalizeResult(r))
}

// normalizeResult keeps the schema's collections as arrays rather than null.
// A zero-bundle scan must emit "verdicts": [] (not null) so consumers such as
// iterating report["verdicts"] don't fail, matching the [] already emitted for
// findings and top_findings.
func normalizeResult(r Result) Result {
	if r.Verdicts == nil {
		r.Verdicts = []score.Verdict{}
	}
	for i := range r.Verdicts {
		if r.Verdicts[i].Findings == nil {
			r.Verdicts[i].Findings = []rules.Finding{}
		}
		if r.Verdicts[i].TopFindings == nil {
			r.Verdicts[i].TopFindings = []rules.Finding{}
		}
	}
	return r
}
