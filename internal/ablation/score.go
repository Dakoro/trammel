package ablation

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

const (
	DecisionPromote = "PROMOTE"
	DecisionHold    = "HOLD"
	DecisionReject  = "REJECT"

	PruneReasonInsufficientGain = "insufficient_median_gain"
	PruneReasonProbeRegression  = "probe_regression"
	PruneReasonProbeFailure     = "probe_failure"

	scoreEps = 1e-12
)

// PreregSpec defines a pre-registered ablation evaluation specification.
// Conditions must be ordered from leanest (most parsimonious) to most verbose.
type PreregSpec struct {
	TaskIDs              []string `json:"task_ids"`
	ReplicatesRequired   int      `json:"replicates_required"`
	MinMedianGain        float64  `json:"min_median_gain"`
	AllowProbeRegression bool     `json:"allow_probe_regression"`
	Conditions           []string `json:"conditions"`
}

// GradedResult represents one blind-graded candidate evaluation row.
type GradedResult struct {
	CandidateID string  `json:"candidate_id"`
	TaskID      string  `json:"task_id"`
	RubricScore float64 `json:"rubric_score"`
	ProbePassed bool    `json:"probe_passed"`
	Leaked      bool    `json:"leaked"`
}

// PrunedCondition records a condition eliminated during parsimony-first scoring.
type PrunedCondition struct {
	Condition string `json:"condition"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail"`
}

// ConditionSummary aggregates non-leaked statistics for one ablation condition.
type ConditionSummary struct {
	Condition        string  `json:"condition"`
	ValidReplicates  int     `json:"valid_replicates"`
	LeakedReplicates int     `json:"leaked_replicates"`
	Median           float64 `json:"median"`
	Min              float64 `json:"min"`
	Max              float64 `json:"max"`
	Spread           float64 `json:"spread"`
	ProbePassCount   int     `json:"probe_pass_count"`
	ProbePassRate    float64 `json:"probe_pass_rate"`
	Status           string  `json:"status"`
	PruneReason      string  `json:"prune_reason,omitempty"`
}

// ScoreReport is the deterministic decision and scorecard emitted by `trammel score`.
type ScoreReport struct {
	SchemaVersion    int                `json:"schema_version"`
	Decision         string             `json:"decision"`
	Winner           string             `json:"winner,omitempty"`
	PrunedConditions []PrunedCondition  `json:"pruned_conditions"`
	Scorecard        []ConditionSummary `json:"scorecard"`
	TaskIDs          []string           `json:"task_ids"`
	ReplicatesReq    int                `json:"replicates_required"`
	MinMedianGain    float64            `json:"min_median_gain"`
	AllowProbeReg    bool               `json:"allow_probe_regression"`
	Timestamp        string             `json:"timestamp"`
}

// LoadPreregSpec reads and validates a pre-registration JSON file.
func LoadPreregSpec(path string) (PreregSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PreregSpec{}, fmt.Errorf("read spec %q: %w", path, err)
	}
	var spec PreregSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return PreregSpec{}, fmt.Errorf("parse spec JSON %q: %w", path, err)
	}
	if err := ValidatePreregSpec(spec); err != nil {
		return PreregSpec{}, err
	}
	return spec, nil
}

// ValidatePreregSpec checks all pre-registration invariants.
func ValidatePreregSpec(spec PreregSpec) error {
	if len(spec.TaskIDs) == 0 {
		return fmt.Errorf("spec.task_ids must contain at least one task_id")
	}
	seenTasks := make(map[string]struct{}, len(spec.TaskIDs))
	for _, tid := range spec.TaskIDs {
		if strings.TrimSpace(tid) == "" {
			return fmt.Errorf("spec.task_ids contains empty task_id")
		}
		if _, dup := seenTasks[tid]; dup {
			return fmt.Errorf("spec.task_ids contains duplicate task_id %q", tid)
		}
		seenTasks[tid] = struct{}{}
	}

	if spec.ReplicatesRequired < 1 {
		return fmt.Errorf("spec.replicates_required must be >= 1 (got %d)", spec.ReplicatesRequired)
	}
	if math.IsNaN(spec.MinMedianGain) || math.IsInf(spec.MinMedianGain, 0) || spec.MinMedianGain < 0 {
		return fmt.Errorf("spec.min_median_gain must be a finite number >= 0 (got %v)", spec.MinMedianGain)
	}
	if len(spec.Conditions) == 0 {
		return fmt.Errorf("spec.conditions must contain at least one condition")
	}
	seenConds := make(map[string]struct{}, len(spec.Conditions))
	for _, c := range spec.Conditions {
		if strings.TrimSpace(c) == "" {
			return fmt.Errorf("spec.conditions contains empty condition")
		}
		if _, dup := seenConds[c]; dup {
			return fmt.Errorf("spec.conditions contains duplicate condition %q", c)
		}
		seenConds[c] = struct{}{}
	}
	return nil
}

// LoadManifest reads and validates a host-side blind-diff manifest JSON file.
func LoadManifest(path string) (Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest %q: %w", path, err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("parse manifest JSON %q: %w", path, err)
	}
	if len(m.Entries) == 0 {
		return Manifest{}, fmt.Errorf("manifest %q contains no entries", path)
	}
	seen := make(map[string]struct{}, len(m.Entries))
	for _, e := range m.Entries {
		if strings.TrimSpace(e.CandidateID) == "" {
			return Manifest{}, fmt.Errorf("manifest %q contains entry with empty candidate_id", path)
		}
		if strings.TrimSpace(e.Condition) == "" {
			return Manifest{}, fmt.Errorf("manifest %q entry %q has empty condition", path, e.CandidateID)
		}
		if _, dup := seen[e.CandidateID]; dup {
			return Manifest{}, fmt.Errorf("manifest %q has duplicate candidate_id %q", path, e.CandidateID)
		}
		seen[e.CandidateID] = struct{}{}
	}
	return m, nil
}

// LoadGradedResults reads a JSON array of GradedResult records.
func LoadGradedResults(path string) ([]GradedResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read results %q: %w", path, err)
	}
	var results []GradedResult
	if err := json.Unmarshal(data, &results); err != nil {
		return nil, fmt.Errorf("parse results JSON %q: %w", path, err)
	}
	return results, nil
}

// Score executes the deterministic pre-registered ablation scoring algorithm:
//  1. Disqualifies leaked replicates (leaked == true)
//  2. Enforces >= replicates_required valid replicates per (task_id, condition)
//  3. Computes median, min/max (spread), and probe pass rate per condition
//  4. Prunes broader conditions that fail min_median_gain or regress probes
//  5. Emits winner, pruned_conditions, decision (PROMOTE|HOLD|REJECT), and scorecard
func Score(spec PreregSpec, manifest Manifest, results []GradedResult) (ScoreReport, error) {
	if err := ValidatePreregSpec(spec); err != nil {
		return ScoreReport{}, err
	}

	candMap := make(map[string]ManifestEntry, len(manifest.Entries))
	for _, e := range manifest.Entries {
		if _, dup := candMap[e.CandidateID]; dup {
			return ScoreReport{}, fmt.Errorf("manifest contains duplicate candidate_id %q", e.CandidateID)
		}
		candMap[e.CandidateID] = e
	}

	taskSet := make(map[string]struct{}, len(spec.TaskIDs))
	for _, tid := range spec.TaskIDs {
		taskSet[tid] = struct{}{}
	}
	condSet := make(map[string]struct{}, len(spec.Conditions))
	for _, c := range spec.Conditions {
		condSet[c] = struct{}{}
	}

	type taskCondKey struct {
		task string
		cond string
	}
	validPerTaskCond := make(map[taskCondKey]int)
	leakedPerTaskCond := make(map[taskCondKey]int)
	scoresByCond := make(map[string][]float64, len(spec.Conditions))
	probePassByCond := make(map[string]int, len(spec.Conditions))
	leakedByCond := make(map[string]int, len(spec.Conditions))

	seenResult := make(map[string]struct{}, len(results))
	for i, r := range results {
		if strings.TrimSpace(r.CandidateID) == "" {
			return ScoreReport{}, fmt.Errorf("results[%d]: candidate_id is required", i)
		}
		if strings.TrimSpace(r.TaskID) == "" {
			return ScoreReport{}, fmt.Errorf("results[%d]: task_id is required", i)
		}
		if math.IsNaN(r.RubricScore) || math.IsInf(r.RubricScore, 0) {
			return ScoreReport{}, fmt.Errorf("results[%d]: rubric_score must be finite", i)
		}

		me, ok := candMap[r.CandidateID]
		if !ok {
			return ScoreReport{}, fmt.Errorf("results[%d]: unknown candidate_id %q not found in manifest", i, r.CandidateID)
		}
		if _, ok := taskSet[r.TaskID]; !ok {
			return ScoreReport{}, fmt.Errorf("results[%d]: unknown task_id %q not in prereg spec", i, r.TaskID)
		}
		if _, ok := condSet[me.Condition]; !ok {
			return ScoreReport{}, fmt.Errorf("results[%d]: candidate %q condition %q not in prereg spec", i, r.CandidateID, me.Condition)
		}

		rk := r.TaskID + "\x00" + r.CandidateID
		if _, dup := seenResult[rk]; dup {
			return ScoreReport{}, fmt.Errorf("duplicate graded result for (task_id=%q, candidate_id=%q)", r.TaskID, r.CandidateID)
		}
		seenResult[rk] = struct{}{}

		tc := taskCondKey{task: r.TaskID, cond: me.Condition}
		if r.Leaked {
			leakedPerTaskCond[tc]++
			leakedByCond[me.Condition]++
			continue
		}

		validPerTaskCond[tc]++
		scoresByCond[me.Condition] = append(scoresByCond[me.Condition], r.RubricScore)
		if r.ProbePassed {
			probePassByCond[me.Condition]++
		}
	}

	// Enforce minimum valid replicates per (task_id, condition).
	for _, tid := range spec.TaskIDs {
		for _, cond := range spec.Conditions {
			tc := taskCondKey{task: tid, cond: cond}
			got := validPerTaskCond[tc]
			if got < spec.ReplicatesRequired {
				leaked := leakedPerTaskCond[tc]
				if leaked > 0 {
					return ScoreReport{}, fmt.Errorf(
						"insufficient valid replicates for task %q, condition %q: got %d (%d disqualified as leaked), required %d",
						tid, cond, got, leaked, spec.ReplicatesRequired,
					)
				}
				return ScoreReport{}, fmt.Errorf(
					"insufficient valid replicates for task %q, condition %q: got %d, required %d",
					tid, cond, got, spec.ReplicatesRequired,
				)
			}
		}
	}

	// Build per-condition summaries in spec order (leanest -> most verbose).
	scorecard := make([]ConditionSummary, len(spec.Conditions))
	for i, cond := range spec.Conditions {
		vals := append([]float64(nil), scoresByCond[cond]...)
		sort.Float64s(vals)

		minV := vals[0]
		maxV := vals[len(vals)-1]
		med := computeMedian(vals)
		probeCount := probePassByCond[cond]
		probeRate := float64(probeCount) / float64(len(vals))

		scorecard[i] = ConditionSummary{
			Condition:        cond,
			ValidReplicates:  len(vals),
			LeakedReplicates: leakedByCond[cond],
			Median:           med,
			Min:              minV,
			Max:              maxV,
			Spread:           maxV - minV,
			ProbePassCount:   probeCount,
			ProbePassRate:    probeRate,
			Status:           "CANDIDATE",
		}
	}

	pruned := make([]PrunedCondition, 0)
	champIdx := 0

	for i := 1; i < len(scorecard); i++ {
		cand := &scorecard[i]
		champ := &scorecard[champIdx]

		probeRegressed := cand.ProbePassRate+scoreEps < champ.ProbePassRate
		medianGain := cand.Median - champ.Median

		if !spec.AllowProbeRegression && probeRegressed {
			detail := fmt.Sprintf("probe_pass_rate %.3f regressed vs leaner champion %q (%.3f)",
				cand.ProbePassRate, champ.Condition, champ.ProbePassRate)
			cand.Status = "PRUNED"
			cand.PruneReason = PruneReasonProbeRegression
			pruned = append(pruned, PrunedCondition{
				Condition: cand.Condition,
				Reason:    PruneReasonProbeRegression,
				Detail:    detail,
			})
			continue
		}

		if medianGain+scoreEps < spec.MinMedianGain {
			detail := fmt.Sprintf("median gain %+.3f (%.3f vs %.3f) below min_median_gain %.3f vs %q",
				medianGain, cand.Median, champ.Median, spec.MinMedianGain, champ.Condition)
			cand.Status = "PRUNED"
			cand.PruneReason = PruneReasonInsufficientGain
			pruned = append(pruned, PrunedCondition{
				Condition: cand.Condition,
				Reason:    PruneReasonInsufficientGain,
				Detail:    detail,
			})
			continue
		}

		// Broader condition earned its extra complexity.
		scorecard[champIdx].Status = "SUPERSEDED"
		champIdx = i
	}

	decision := DecisionHold
	winner := scorecard[champIdx].Condition

	if scorecard[champIdx].ProbePassRate <= scoreEps {
		decision = DecisionReject
		winner = ""
		scorecard[champIdx].Status = "REJECTED"
		scorecard[champIdx].PruneReason = PruneReasonProbeFailure
		pruned = append(pruned, PrunedCondition{
			Condition: scorecard[champIdx].Condition,
			Reason:    PruneReasonProbeFailure,
			Detail:    fmt.Sprintf("surviving condition %q failed all probes (probe_pass_rate=0.000)", scorecard[champIdx].Condition),
		})
	} else if champIdx > 0 {
		decision = DecisionPromote
		scorecard[champIdx].Status = "WINNER"
	} else {
		decision = DecisionHold
		scorecard[champIdx].Status = "WINNER"
	}

	return ScoreReport{
		SchemaVersion:    contract.SchemaVersion1,
		Decision:         decision,
		Winner:           winner,
		PrunedConditions: pruned,
		Scorecard:        scorecard,
		TaskIDs:          append([]string(nil), spec.TaskIDs...),
		ReplicatesReq:    spec.ReplicatesRequired,
		MinMedianGain:    spec.MinMedianGain,
		AllowProbeReg:    spec.AllowProbeRegression,
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func computeMedian(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	mid := n / 2
	if n%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2.0
}

// FormatScoreJSON marshals a ScoreReport as pretty-printed JSON.
func FormatScoreJSON(rep ScoreReport) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

// FormatScoreHuman renders a ScoreReport for human terminal consumption.
func FormatScoreHuman(rep ScoreReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Ablation Decision: %s\n", rep.Decision)
	if rep.Winner != "" {
		fmt.Fprintf(&b, "Winner:            %s\n", rep.Winner)
	} else {
		fmt.Fprintf(&b, "Winner:            (none)\n")
	}
	fmt.Fprintf(&b, "Tasks:             %s (replicates_required=%d, min_median_gain=%.3g, allow_probe_regression=%t)\n",
		strings.Join(rep.TaskIDs, ", "), rep.ReplicatesReq, rep.MinMedianGain, rep.AllowProbeReg)

	b.WriteString("\nScorecard (leanest -> most verbose):\n")
	for _, s := range rep.Scorecard {
		extra := ""
		if s.PruneReason != "" {
			extra = " reason=" + s.PruneReason
		}
		if s.LeakedReplicates > 0 {
			extra += fmt.Sprintf(" leaked=%d", s.LeakedReplicates)
		}
		fmt.Fprintf(&b, "  [%s] %s — median=%.3f (min=%.3f max=%.3f spread=%.3f) probe=%.1f%% (%d/%d) valid=%d%s\n",
			s.Status, s.Condition, s.Median, s.Min, s.Max, s.Spread,
			s.ProbePassRate*100, s.ProbePassCount, s.ValidReplicates, s.ValidReplicates, extra)
	}

	if len(rep.PrunedConditions) > 0 {
		b.WriteString("\nPruned conditions:\n")
		for _, p := range rep.PrunedConditions {
			fmt.Fprintf(&b, "  - %s (%s): %s\n", p.Condition, p.Reason, p.Detail)
		}
	}
	return b.String()
}
