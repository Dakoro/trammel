package compare

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

const (
	ModeExecute = "execute"
	ModeFromDB  = "from_db"

	StatusPass   = "PASS"
	StatusNoPass = "NO_PASS"
	StatusError  = "ERROR"

	metricTieEps = 1e-12
)

// CandidateSpec describes one candidate passed via --candidate.
type CandidateSpec struct {
	Label    string
	Model    string
	Harness  string
	DiffPath string
	Branch   string
}

// ParseCandidateSpec strictly parses a comma-separated candidate specification:
// label=<l>,model=<m>,harness=<h>,diff=<path>  OR  branch=<ref>
func ParseCandidateSpec(raw string) (CandidateSpec, error) {
	if strings.TrimSpace(raw) == "" {
		return CandidateSpec{}, fmt.Errorf("empty --candidate specification")
	}

	var spec CandidateSpec
	seen := make(map[string]bool)

	parts := strings.Split(raw, ",")
	for _, part := range parts {
		if part == "" {
			return CandidateSpec{}, fmt.Errorf("invalid --candidate %q: empty key=value segment", raw)
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return CandidateSpec{}, fmt.Errorf("invalid --candidate %q: expected key=value, got %q", raw, part)
		}
		key := strings.TrimSpace(kv[0])
		val := strings.TrimSpace(kv[1])
		if key == "" || val == "" {
			return CandidateSpec{}, fmt.Errorf("invalid --candidate %q: empty key or value in %q", raw, part)
		}
		if seen[key] {
			return CandidateSpec{}, fmt.Errorf("invalid --candidate %q: duplicate key %q", raw, key)
		}
		seen[key] = true

		switch key {
		case "label":
			spec.Label = val
		case "model":
			spec.Model = val
		case "harness":
			spec.Harness = val
		case "diff":
			spec.DiffPath = val
		case "branch":
			spec.Branch = val
		default:
			return CandidateSpec{}, fmt.Errorf("invalid --candidate %q: unknown key %q (allowed: label, model, harness, diff, branch)", raw, key)
		}
	}

	if spec.Label == "" {
		return CandidateSpec{}, fmt.Errorf("invalid --candidate %q: label is required", raw)
	}
	hasDiff := spec.DiffPath != ""
	hasBranch := spec.Branch != ""
	if hasDiff == hasBranch {
		return CandidateSpec{}, fmt.Errorf("invalid --candidate %q: exactly one of diff or branch is required", raw)
	}
	return spec, nil
}

// ValidateCandidates verifies there is at least one candidate and all labels are unique.
func ValidateCandidates(specs []CandidateSpec) error {
	if len(specs) == 0 {
		return fmt.Errorf("at least one --candidate is required")
	}
	seenLabels := make(map[string]struct{}, len(specs))
	for _, s := range specs {
		if _, dup := seenLabels[s.Label]; dup {
			return fmt.Errorf("duplicate candidate label %q", s.Label)
		}
		seenLabels[s.Label] = struct{}{}
	}
	return nil
}

// Entry represents one ranked candidate in a compare tournament report.
// It is always constructed from disclosure-filtered verdicts so held_out secrets never leak.
type Entry struct {
	Rank         int                  `json:"rank"`
	RunID        string               `json:"run_id,omitempty"`
	Label        string               `json:"label"`
	Model        string               `json:"model,omitempty"`
	Harness      string               `json:"harness,omitempty"`
	TaskID       string               `json:"task_id,omitempty"`
	Status       string               `json:"status"`
	DiffSHA256   string               `json:"diff_sha256,omitempty"`
	FilesChanged int                  `json:"files_changed"`
	LinesAdded   int                  `json:"lines_added"`
	LinesDeleted int                  `json:"lines_deleted"`
	NetLOC       int                  `json:"net_loc"`
	DurationMS   int64                `json:"duration_ms"`
	MetricGain   *float64             `json:"metric_gain,omitempty"`
	Metrics      []gates.MetricResult `json:"metrics,omitempty"`
	FailedGate   string               `json:"failed_gate,omitempty"`
	FailedRuleID string               `json:"failed_rule_id,omitempty"`
	Summary      string               `json:"summary,omitempty"`
	Error        string               `json:"error,omitempty"`
}

// Report is the structured output of `trammel compare`.
type Report struct {
	SchemaVersion  int     `json:"schema_version"`
	Mode           string  `json:"mode"`
	Status         string  `json:"status"`
	ContractName   string  `json:"contract_name,omitempty"`
	ContractSHA256 string  `json:"contract_sha256"`
	BaseRef        string  `json:"base_ref,omitempty"`
	BaseSHA        string  `json:"base_sha,omitempty"`
	TaskID         string  `json:"task_id,omitempty"`
	Disclosure     string  `json:"disclosure,omitempty"`
	PassCount      int     `json:"pass_count"`
	FailCount      int     `json:"fail_count"`
	ErrorCount     int     `json:"error_count"`
	Winner         string  `json:"winner,omitempty"`
	Entries        []Entry `json:"entries"`
	Timestamp      string  `json:"timestamp"`
}

// EntryFromPublicVerdict builds a strictly non-leaking Entry from a disclosure-filtered Verdict.
func EntryFromPublicVerdict(runID string, prov store.Provenance, pub report.Verdict) Entry {
	label := prov.Label
	if label == "" {
		label = runID
	}
	e := Entry{
		RunID:        runID,
		Label:        label,
		Model:        prov.Model,
		Harness:      prov.Harness,
		TaskID:       prov.TaskID,
		Status:       pub.Status,
		DiffSHA256:   pub.DiffSHA256,
		FilesChanged: pub.DiffStats.FilesChanged,
		LinesAdded:   pub.DiffStats.LinesAdded,
		LinesDeleted: pub.DiffStats.LinesDeleted,
		NetLOC:       pub.DiffStats.NetLOC,
		DurationMS:   pub.DurationMS,
		Error:        pub.Error,
	}
	if len(pub.Metrics) > 0 {
		e.Metrics = append([]gates.MetricResult(nil), pub.Metrics...)
		if gain, ok := computeOrientedMetricGain(pub.Metrics); ok {
			e.MetricGain = &gain
		}
	}
	populateFailureSummary(&e, pub)
	return e
}

// EntryFromRunRecord builds a strictly non-leaking Entry from a persisted SQLite RunRecord
// using only redacted_verdict_json (never verdict_json).
func EntryFromRunRecord(rec store.RunRecord) Entry {
	label := rec.Label
	if label == "" {
		label = rec.ID
	}
	e := Entry{
		RunID:        rec.ID,
		Label:        label,
		Model:        rec.Model,
		Harness:      rec.Harness,
		TaskID:       rec.TaskID,
		Status:       rec.Status,
		DiffSHA256:   rec.DiffSHA256,
		FilesChanged: rec.FilesChanged,
		LinesAdded:   rec.LinesAdded,
		LinesDeleted: rec.LinesDeleted,
		NetLOC:       rec.NetLOC,
		DurationMS:   rec.DurationMS,
	}

	if strings.TrimSpace(rec.RedactedVerdictJSON) != "" {
		var pub report.Verdict
		if err := json.Unmarshal([]byte(rec.RedactedVerdictJSON), &pub); err == nil {
			if e.Error == "" {
				e.Error = pub.Error
			}
			if len(pub.Metrics) > 0 {
				e.Metrics = append([]gates.MetricResult(nil), pub.Metrics...)
				if gain, ok := computeOrientedMetricGain(pub.Metrics); ok {
					e.MetricGain = &gain
				}
			}
			populateFailureSummary(&e, pub)
		}
	}
	if len(e.Metrics) == 0 && strings.TrimSpace(rec.MetricsJSON) != "" && rec.Disclosure != contract.DisclosureLadder {
		var metrics []gates.MetricResult
		if err := json.Unmarshal([]byte(rec.MetricsJSON), &metrics); err == nil && len(metrics) > 0 {
			e.Metrics = metrics
			if gain, ok := computeOrientedMetricGain(metrics); ok {
				e.MetricGain = &gain
			}
		}
	}
	return e
}

func populateFailureSummary(e *Entry, pub report.Verdict) {
	if pub.Status != report.VerdictFail {
		return
	}
	for _, g := range pub.Gates {
		if g.Status == gates.StatusFail {
			e.FailedGate = g.Name
			if len(g.Findings) > 0 {
				e.FailedRuleID = g.Findings[0].RuleID
			}
			e.Summary = g.Summary
			if g.Name == contract.GateHeldOut && (pub.Disclosure == contract.DisclosureOpaque || pub.Disclosure == contract.DisclosureLadder) {
				e.FailedRuleID = ""
				e.Summary = "held-out verification failed"
			}
			break
		}
	}
}

func computeOrientedMetricGain(metrics []gates.MetricResult) (float64, bool) {
	sum := 0.0
	anyUnmasked := false
	for _, m := range metrics {
		if m.Masked {
			continue
		}
		sum += m.Delta
		anyUnmasked = true
	}
	return sum, anyUnmasked
}

func statusRank(status string) int {
	switch status {
	case report.VerdictPass:
		return 0
	case report.VerdictFail:
		return 1
	case report.VerdictError:
		return 2
	default:
		return 3
	}
}

// RankEntries deterministically ranks entries in place:
//  1. PASS before FAIL before ERROR
//  2. Best oriented metric gain (when present)
//  3. Lowest net_loc (favors parsimony / anti-bloat)
//  4. Lowest duration_ms
//  5. Lexicographical label (with run_id as ultimate tie-breaker)
func RankEntries(entries []Entry) {
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]

		// 1. Status order
		ra, rb := statusRank(a.Status), statusRank(b.Status)
		if ra != rb {
			return ra < rb
		}

		// 2. Oriented metric gain (higher is better)
		if a.MetricGain != nil && b.MetricGain != nil {
			if math.Abs(*a.MetricGain-*b.MetricGain) > metricTieEps {
				return *a.MetricGain > *b.MetricGain
			}
		} else if (a.MetricGain != nil) != (b.MetricGain != nil) {
			return a.MetricGain != nil
		}

		// 3. Lowest net_loc (parsimony / anti-bloat)
		if a.NetLOC != b.NetLOC {
			return a.NetLOC < b.NetLOC
		}

		// 4. Lowest duration_ms
		if a.DurationMS != b.DurationMS {
			return a.DurationMS < b.DurationMS
		}

		// 5. Lexicographical label
		if a.Label != b.Label {
			return a.Label < b.Label
		}
		return a.RunID < b.RunID
	})

	for i := range entries {
		entries[i].Rank = i + 1
	}
}

// BuildReport finalizes counts, ranking, winner, and status on a Report.
func BuildReport(rep Report) Report {
	rep.SchemaVersion = contract.SchemaVersion1
	if rep.Timestamp == "" {
		rep.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if rep.Entries == nil {
		rep.Entries = make([]Entry, 0)
	}
	RankEntries(rep.Entries)

	rep.PassCount = 0
	rep.FailCount = 0
	rep.ErrorCount = 0
	rep.Winner = ""
	for _, e := range rep.Entries {
		switch e.Status {
		case report.VerdictPass:
			rep.PassCount++
			if rep.Winner == "" {
				rep.Winner = e.Label
			}
		case report.VerdictFail:
			rep.FailCount++
		default:
			rep.ErrorCount++
		}
	}

	if rep.PassCount > 0 {
		rep.Status = StatusPass
	} else {
		rep.Status = StatusNoPass
	}
	return rep
}

// FormatJSON marshals a Report as indented JSON.
func FormatJSON(rep Report) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

// FormatHuman renders a compare tournament Report for terminal display.
func FormatHuman(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Compare:  %s (mode=%s, pass=%d, fail=%d, error=%d)\n",
		rep.Status, rep.Mode, rep.PassCount, rep.FailCount, rep.ErrorCount)
	if rep.ContractName != "" {
		fmt.Fprintf(&b, "Contract: %s [%s]\n", rep.ContractName, shortSHA(rep.ContractSHA256))
	} else if rep.ContractSHA256 != "" {
		fmt.Fprintf(&b, "Contract: %s\n", rep.ContractSHA256)
	}
	if rep.BaseSHA != "" {
		if rep.BaseRef != "" {
			fmt.Fprintf(&b, "Base:     %s (%s)\n", rep.BaseRef, shortSHA(rep.BaseSHA))
		} else {
			fmt.Fprintf(&b, "Base:     %s\n", shortSHA(rep.BaseSHA))
		}
	}
	if rep.TaskID != "" {
		fmt.Fprintf(&b, "Task ID:  %s\n", rep.TaskID)
	}
	if rep.Winner != "" {
		fmt.Fprintf(&b, "Winner:   %s\n", rep.Winner)
	}

	if len(rep.Entries) == 0 {
		b.WriteString("\nNo candidate runs found.\n")
		return b.String()
	}

	b.WriteString("\nRanking:\n")
	for _, e := range rep.Entries {
		var meta []string
		if e.Model != "" {
			meta = append(meta, "model="+e.Model)
		}
		if e.Harness != "" {
			meta = append(meta, "harness="+e.Harness)
		}
		if e.MetricGain != nil {
			meta = append(meta, fmt.Sprintf("metric_gain=%+.4g", *e.MetricGain))
		}
		meta = append(meta, fmt.Sprintf("net_loc=%+d", e.NetLOC))
		meta = append(meta, fmt.Sprintf("dur=%dms", e.DurationMS))
		if e.FailedGate != "" {
			if e.FailedRuleID != "" {
				meta = append(meta, fmt.Sprintf("failed=%s:%s", e.FailedGate, e.FailedRuleID))
			} else {
				meta = append(meta, fmt.Sprintf("failed=%s", e.FailedGate))
			}
		} else if e.Error != "" {
			meta = append(meta, "error="+e.Error)
		}
		fmt.Fprintf(&b, "  #%d [%s] %s (%s)\n", e.Rank, e.Status, e.Label, strings.Join(meta, ", "))
	}
	return b.String()
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
