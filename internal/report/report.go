package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/gitwt"
)

const (
	VerdictPass  = "PASS"
	VerdictFail  = "FAIL"
	VerdictError = "ERROR"
)

// DiffStats summarizes candidate patch dimensions.
type DiffStats struct {
	FilesChanged int `json:"files_changed"`
	LinesAdded   int `json:"lines_added"`
	LinesDeleted int `json:"lines_deleted"`
	NetLOC       int `json:"net_loc"`
}

// Verdict is the top-level structured evaluation report emitted by `trammel verify`.
type Verdict struct {
	SchemaVersion    int                  `json:"schema_version"`
	Status           string               `json:"status"`
	Reason           string               `json:"reason,omitempty"`
	Stage            string               `json:"stage"`
	ContractName     string               `json:"contract_name"`
	ContractSHA256   string               `json:"contract_sha256"`
	BaseRef          string               `json:"base_ref"`
	BaseSHA          string               `json:"base_sha,omitempty"`
	DiffSHA256       string               `json:"diff_sha256,omitempty"`
	DurationMS       int64                `json:"duration_ms"`
	Disclosure       string               `json:"disclosure"`
	DiffStats        DiffStats            `json:"diff_stats"`
	Metrics          []gates.MetricResult `json:"metrics,omitempty"`
	Gates            []gates.Result       `json:"gates"`
	Error            string               `json:"error,omitempty"`
	BudgetExceeded   bool                 `json:"budget_exceeded,omitempty"`
	ProbingSuspected bool                 `json:"probing_suspected,omitempty"`
	Timestamp        string               `json:"timestamp"`
	TouchedFiles     []string             `json:"-"`
}

// DisclosureOptions controls held-out rule ID pseudonymization and ladder
// high-water masking when producing a public agent-facing Verdict.
type DisclosureOptions struct {
	HeldOutRuleAliases map[string]string
	MetricHighWater    map[string]float64
	MetricMinGains     map[string]float64
}

const ladderMinEpsilon = 1e-9

// IsMetricLadderImproved reports whether a passing candidate metric strictly
// improves over its current high-water mark (or baseline if none recorded) by
// at least max(minGain, 1e-9) along its configured direction.
func IsMetricLadderImproved(m gates.MetricResult, highWater map[string]float64, minGain float64) bool {
	if m.Status != gates.StatusPass {
		return false
	}
	ref := m.Baseline
	if highWater != nil {
		if prev, ok := highWater[m.ID]; ok {
			ref = prev
		}
	}
	threshold := math.Max(minGain, ladderMinEpsilon)
	gain := gates.OrientedDelta(m.Direction, ref, m.Candidate)
	return gain+1e-12 >= threshold
}

// DiffSHA256 computes the canonical hex SHA-256 of raw diff bytes.
func DiffSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// NewVerdict initializes a Verdict skeleton with metadata and diff stats.
func NewVerdict(c *contract.Contract, stage, baseSHA, disclosure string, d *gitwt.Diff) Verdict {
	stats := DiffStats{}
	diffHash := ""
	var touched []string
	if d != nil {
		stats = DiffStats{
			FilesChanged: len(d.Files),
			LinesAdded:   d.TotalAdded,
			LinesDeleted: d.TotalDeleted,
			NetLOC:       d.NetLOC,
		}
		diffHash = DiffSHA256(d.Raw)
		seen := make(map[string]struct{}, len(d.Files))
		for _, f := range d.Files {
			p := f.PrimaryPath()
			if p == "" {
				continue
			}
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			touched = append(touched, p)
		}
		sort.Strings(touched)
	}
	return Verdict{
		SchemaVersion:  contract.SchemaVersion1,
		Status:         VerdictPass,
		Stage:          stage,
		ContractName:   c.Name,
		ContractSHA256: c.SHA256,
		BaseRef:        c.BaseRef,
		BaseSHA:        baseSHA,
		DiffSHA256:     diffHash,
		Disclosure:     disclosure,
		DiffStats:      stats,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		TouchedFiles:   touched,
	}
}

// ApplyDisclosure returns a deep-copied public Verdict suitable for stdout:
// - held_out gate is filtered according to disclosure (opaque | summary | ladder | full),
// - stdout and stderr are omitted on PASS commands across all gates to keep agent
//   context lean (while --audit-log retains the full unfiltered Verdict).
func ApplyDisclosure(v Verdict, disclosure string) Verdict {
	return ApplyDisclosureWithOptions(v, disclosure, DisclosureOptions{})
}

// ApplyDisclosureWithOptions filters a raw Verdict into a public agent-facing Verdict,
// additionally applying held_out rule ID pseudonymization (ho-01, ho-02, ...) and
// ladder high-water masking on quantitative metrics when configured.
func ApplyDisclosureWithOptions(v Verdict, disclosure string, opts DisclosureOptions) Verdict {
	out := v
	out.Disclosure = disclosure
	// Host-only anti-probing telemetry stays in --audit-log / raw verdict_json only.
	out.BudgetExceeded = false
	out.ProbingSuspected = false
	if v.TouchedFiles != nil {
		out.TouchedFiles = append([]string(nil), v.TouchedFiles...)
	}

	maskedMetrics := make(map[string]bool)
	if v.Metrics != nil {
		out.Metrics = make([]gates.MetricResult, len(v.Metrics))
		for i, m := range v.Metrics {
			out.Metrics[i] = applyMetricLadder(m, disclosure, opts, maskedMetrics)
		}
	}

	out.Gates = make([]gates.Result, len(v.Gates))
	for i, gr := range v.Gates {
		switch gr.Name {
		case contract.GateHeldOut:
			out.Gates[i] = filterHeldOutGate(gr, disclosure, opts.HeldOutRuleAliases)
		case contract.GateMetrics:
			cp := cloneGateResultForPublic(gr)
			if disclosure == contract.DisclosureLadder {
				cp = applyMetricsGateLadder(cp, opts, maskedMetrics)
			}
			out.Gates[i] = cp
		default:
			out.Gates[i] = cloneGateResultForPublic(gr)
		}
	}
	return out
}

func applyMetricLadder(m gates.MetricResult, disclosure string, opts DisclosureOptions, maskedMetrics map[string]bool) gates.MetricResult {
	if disclosure != contract.DisclosureLadder {
		return m
	}
	minGain := 0.0
	if opts.MetricMinGains != nil {
		minGain = opts.MetricMinGains[m.ID]
	}
	if IsMetricLadderImproved(m, opts.MetricHighWater, minGain) {
		m.Masked = false
		m.LadderStatus = gates.LadderStatusImproved
		return m
	}
	maskedMetrics[m.ID] = true
	m.Candidate = 0
	m.Delta = 0
	m.Masked = true
	m.LadderStatus = gates.LadderStatusNoImprovement
	return m
}

func applyMetricsGateLadder(gr gates.Result, opts DisclosureOptions, maskedMetrics map[string]bool) gates.Result {
	if len(gr.Metrics) > 0 {
		updated := make([]gates.MetricResult, len(gr.Metrics))
		for i, m := range gr.Metrics {
			updated[i] = applyMetricLadder(m, contract.DisclosureLadder, opts, maskedMetrics)
		}
		gr.Metrics = updated
	}
	if len(maskedMetrics) == 0 {
		return gr
	}
	gr.Redacted = true

	// Redact candidate stdout/stderr for masked metrics so raw numbers do not leak.
	for i := range gr.Commands {
		cmdID := gr.Commands[i].ID
		if strings.HasSuffix(cmdID, ":candidate") {
			metricID := strings.TrimSuffix(cmdID, ":candidate")
			if maskedMetrics[metricID] {
				gr.Commands[i].Stdout = ""
				gr.Commands[i].Stderr = ""
			}
		}
	}

	// Redact numeric candidate/delta details from metric regression/gain findings.
	for i := range gr.Findings {
		f := &gr.Findings[i]
		if f.RuleID == gates.RuleMetricsRegression || f.RuleID == gates.RuleMetricsInsufficientGain {
			for metricID := range maskedMetrics {
				if strings.Contains(f.Message, fmt.Sprintf("%q", metricID)) {
					f.Message = fmt.Sprintf("metric %q did not improve over high-water mark (values redacted under ladder disclosure)", metricID)
					break
				}
			}
		}
	}
	return gr
}

func cloneGateResultForPublic(gr gates.Result) gates.Result {
	cp := gr
	if gr.Findings != nil {
		cp.Findings = append([]gates.Finding(nil), gr.Findings...)
	}
	if gr.Metrics != nil {
		cp.Metrics = append([]gates.MetricResult(nil), gr.Metrics...)
	}
	if gr.Commands != nil {
		cp.Commands = make([]gates.CommandOutcome, len(gr.Commands))
		for i, c := range gr.Commands {
			cmdCopy := c
			if c.Cmd != nil {
				cmdCopy.Cmd = append([]string(nil), c.Cmd...)
			}
			// Omit stdout/stderr on passing commands to keep stdout JSON concise.
			if cmdCopy.Status == gates.StatusPass {
				cmdCopy.Stdout = ""
				cmdCopy.Stderr = ""
			}
			cp.Commands[i] = cmdCopy
		}
	}
	return cp
}

func filterHeldOutGate(gr gates.Result, disclosure string, ruleAliases map[string]string) gates.Result {
	switch disclosure {
	case contract.DisclosureFull:
		cp := cloneGateResultForPublic(gr)
		cp.Redacted = false
		return cp

	case contract.DisclosureOpaque, contract.DisclosureLadder:
		// Opaque and ladder leak nothing beyond binary gate status.
		msg := "held-out verification passed"
		if gr.Status == gates.StatusFail {
			msg = "held-out verification failed"
		} else if gr.Status == gates.StatusSkipped {
			msg = "held-out gate not configured"
		}
		return gates.Result{
			Name:       gr.Name,
			Status:     gr.Status,
			DurationMS: gr.DurationMS,
			Summary:    msg,
			Redacted:   true,
		}

	default: // summary
		passed := 0
		failed := 0
		for _, c := range gr.Commands {
			if c.Status == gates.StatusPass {
				passed++
			} else if c.Status == gates.StatusFail {
				failed++
			}
		}
		summary := fmt.Sprintf("%d/%d held-out command(s) passed", passed, len(gr.Commands))
		if gr.Status == gates.StatusSkipped {
			summary = "held-out gate not configured"
		} else if failed > 0 {
			summary = fmt.Sprintf("%d/%d held-out command(s) failed (output redacted under summary disclosure)", failed, len(gr.Commands))
		}
		// Omit commands (including exit_code) completely; keep only sanitized rule_id findings
		// (pseudonymized to ho-01, ho-02, ... when redact_rule_ids is enabled).
		var findings []gates.Finding
		for _, f := range gr.Findings {
			displayID := f.RuleID
			if len(ruleAliases) > 0 {
				if alias, ok := ruleAliases[f.RuleID]; ok {
					displayID = alias
				} else {
					displayID = "ho-00"
				}
			}
			findings = append(findings, gates.Finding{
				RuleID:  displayID,
				Message: fmt.Sprintf("held-out check %q failed", displayID),
			})
		}
		return gates.Result{
			Name:       gr.Name,
			Status:     gr.Status,
			DurationMS: gr.DurationMS,
			Summary:    summary,
			Redacted:   true,
			Findings:   findings,
		}
	}
}

// FormatJSON marshals the Verdict as pretty-printed JSON.
func FormatJSON(v Verdict) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

// FormatHuman renders the Verdict for human terminal consumption.
func FormatHuman(v Verdict) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Verdict:  %s (stage=%s, disclosure=%s)\n", v.Status, v.Stage, v.Disclosure)
	fmt.Fprintf(&b, "Contract: %s [%s]\n", v.ContractName, shortSHA(v.ContractSHA256))
	if v.BaseSHA != "" {
		fmt.Fprintf(&b, "Base:     %s (%s)\n", v.BaseRef, shortSHA(v.BaseSHA))
	} else {
		fmt.Fprintf(&b, "Base:     %s\n", v.BaseRef)
	}
	fmt.Fprintf(&b, "Diff:     %d file(s), +%d/-%d (net %d)\n",
		v.DiffStats.FilesChanged, v.DiffStats.LinesAdded, v.DiffStats.LinesDeleted, v.DiffStats.NetLOC)

	if v.Error != "" {
		fmt.Fprintf(&b, "Error:    %s\n", v.Error)
	}

	if len(v.Gates) > 0 {
		b.WriteString("\nGates:\n")
		for _, g := range v.Gates {
			fmt.Fprintf(&b, "  [%s] %s (%dms)", g.Status, g.Name, g.DurationMS)
			if g.Summary != "" {
				fmt.Fprintf(&b, " — %s", g.Summary)
			}
			b.WriteByte('\n')
			for _, m := range g.Metrics {
				if m.Masked || m.LadderStatus == gates.LadderStatusNoImprovement {
					fmt.Fprintf(&b, "    * %s: baseline=%.6g candidate=<redacted> delta=<redacted> (%s) [%s, %s]\n",
						m.ID, m.Baseline, m.Direction, m.Status, gates.LadderStatusNoImprovement)
				} else if m.LadderStatus != "" {
					fmt.Fprintf(&b, "    * %s: baseline=%.6g candidate=%.6g delta=%+.6g (%s) [%s, %s]\n",
						m.ID, m.Baseline, m.Candidate, m.Delta, m.Direction, m.Status, m.LadderStatus)
				} else {
					fmt.Fprintf(&b, "    * %s: baseline=%.6g candidate=%.6g delta=%+.6g (%s) [%s]\n",
						m.ID, m.Baseline, m.Candidate, m.Delta, m.Direction, m.Status)
				}
			}
			for _, f := range g.Findings {
				loc := ""
				if f.Path != "" {
					if f.Line > 0 {
						loc = fmt.Sprintf(" %s:%d", f.Path, f.Line)
					} else {
						loc = fmt.Sprintf(" %s", f.Path)
					}
				}
				if contract.IsAdvisorySeverity(f.Severity) {
					fmt.Fprintf(&b, "    - [ADVISORY] (%s)%s: %s\n", f.RuleID, loc, f.Message)
				} else {
					fmt.Fprintf(&b, "    - (%s)%s: %s\n", f.RuleID, loc, f.Message)
				}
			}
			for _, c := range g.Commands {
				if c.Status == gates.StatusFail {
					if c.Stdout != "" {
						fmt.Fprintf(&b, "      stdout [%s]: %s\n", c.ID, strings.TrimSpace(c.Stdout))
					}
					if c.Stderr != "" {
						fmt.Fprintf(&b, "      stderr [%s]: %s\n", c.ID, strings.TrimSpace(c.Stderr))
					}
				}
			}
		}
	}
	return b.String()
}

// AppendAuditLog appends one unfiltered JSONL Verdict record to hostPath (mode 0600).
func AppendAuditLog(hostPath string, fullVerdict Verdict) error {
	absPath, err := filepath.Abs(hostPath)
	if err != nil {
		return fmt.Errorf("resolve audit log path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return fmt.Errorf("create audit log dir: %w", err)
	}
	line, err := json.Marshal(fullVerdict)
	if err != nil {
		return fmt.Errorf("marshal audit record: %w", err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log %q: %w", absPath, err)
	}
	_, writeErr := f.Write(line)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write audit log: %w", writeErr)
	}
	return closeErr
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
