package gates

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
)

const (
	RuleMetricsRegression       = "metrics.regression"
	RuleMetricsInsufficientGain = "metrics.insufficient_gain"
	RuleMetricsCommandFailed    = "metrics.command_failed"
	RuleMetricsParseError       = "metrics.parse_error"

	metricFloatEpsilon = 1e-12
)

// MetricsGate runs quantitative metric commands against both baseline (base_sha)
// and candidate worktrees, enforcing anti-regression, anti-churn (min_gain),
// and optional anti-bloat (allow_bloat_reduction when net_loc < 0).
type MetricsGate struct{}

func (g *MetricsGate) Name() string { return contract.GateMetrics }

func (g *MetricsGate) Run(ctx context.Context, ec EvalContext) (Result, error) {
	start := time.Now()
	res := Result{
		Name:   g.Name(),
		Status: StatusPass,
	}

	mg := ec.Contract.Gates.Metrics
	if !mg.IsConfigured() {
		res.Status = StatusSkipped
		res.DurationMS = time.Since(start).Milliseconds()
		res.Summary = "no metric commands configured"
		return res, nil
	}

	baseDir := ec.BaselineWorktreeDir
	if baseDir == "" {
		if ec.BaseSHA == "" {
			return res, fmt.Errorf("metrics gate requires BaseSHA to evaluate baseline")
		}
		baseWT, err := gitwt.CreateWorktree(ctx, ec.Contract.CanonicalRepo, ec.BaseSHA)
		if err != nil {
			return res, fmt.Errorf("create metrics baseline worktree: %w", err)
		}
		defer func() {
			_ = baseWT.Close()
		}()
		baseDir = baseWT.Dir
	}

	type evaluatedMetric struct {
		cmd    contract.MetricCommand
		result MetricResult
		valid  bool
	}

	evals := make([]evaluatedMetric, 0, len(mg.Commands))
	hasHardFailure := false
	hasRegression := false

	for _, mc := range mg.Commands {
		baseOutcome, baseFinding, err := runCommandInDir(ctx, ec, mc.ID+":baseline", mc.Cmd, mc.Timeout.Effective(), baseDir)
		if err != nil {
			return res, err
		}
		res.Commands = append(res.Commands, baseOutcome)
		if baseFinding != nil {
			hasHardFailure = true
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleMetricsCommandFailed,
				Message: fmt.Sprintf("metric %q baseline failed: %s", mc.ID, baseFinding.Message),
			})
			evals = append(evals, evaluatedMetric{
				cmd: mc,
				result: MetricResult{
					ID:        mc.ID,
					Direction: mc.Direction,
					Status:    StatusFail,
				},
			})
			if !ec.KeepGoing {
				break
			}
			continue
		}

		baseVal, err := ExtractMetricValue(mc, baseOutcome.Stdout)
		if err != nil {
			hasHardFailure = true
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleMetricsParseError,
				Message: fmt.Sprintf("metric %q baseline parse failed: %v", mc.ID, err),
			})
			evals = append(evals, evaluatedMetric{
				cmd: mc,
				result: MetricResult{
					ID:        mc.ID,
					Direction: mc.Direction,
					Status:    StatusFail,
				},
			})
			if !ec.KeepGoing {
				break
			}
			continue
		}

		candOutcome, candFinding, err := runCommandInDir(ctx, ec, mc.ID+":candidate", mc.Cmd, mc.Timeout.Effective(), ec.WorktreeDir)
		if err != nil {
			return res, err
		}
		res.Commands = append(res.Commands, candOutcome)
		if candFinding != nil {
			hasHardFailure = true
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleMetricsCommandFailed,
				Message: fmt.Sprintf("metric %q candidate failed: %s", mc.ID, candFinding.Message),
			})
			evals = append(evals, evaluatedMetric{
				cmd: mc,
				result: MetricResult{
					ID:        mc.ID,
					Baseline:  baseVal,
					Direction: mc.Direction,
					Status:    StatusFail,
				},
			})
			if !ec.KeepGoing {
				break
			}
			continue
		}

		candVal, err := ExtractMetricValue(mc, candOutcome.Stdout)
		if err != nil {
			hasHardFailure = true
			res.Findings = append(res.Findings, Finding{
				RuleID:  RuleMetricsParseError,
				Message: fmt.Sprintf("metric %q candidate parse failed: %v", mc.ID, err),
			})
			evals = append(evals, evaluatedMetric{
				cmd: mc,
				result: MetricResult{
					ID:        mc.ID,
					Baseline:  baseVal,
					Direction: mc.Direction,
					Status:    StatusFail,
				},
			})
			if !ec.KeepGoing {
				break
			}
			continue
		}

		delta := OrientedDelta(mc.Direction, baseVal, candVal)
		mr := MetricResult{
			ID:        mc.ID,
			Baseline:  baseVal,
			Candidate: candVal,
			Delta:     delta,
			Direction: mc.Direction,
			Status:    StatusPass,
		}

		if delta < -mc.MaxRegression-metricFloatEpsilon {
			mr.Status = StatusFail
			hasRegression = true
			res.Findings = append(res.Findings, Finding{
				RuleID: RuleMetricsRegression,
				Message: fmt.Sprintf(
					"metric %q regressed by %.6g (baseline=%.6g, candidate=%.6g, delta=%.6g, max_regression=%.6g, direction=%s)",
					mc.ID, -delta, baseVal, candVal, delta, mc.MaxRegression, mc.Direction,
				),
			})
		}

		evals = append(evals, evaluatedMetric{
			cmd:    mc,
			result: mr,
			valid:  true,
		})
	}

	netLOC := 0
	if ec.Diff != nil {
		netLOC = ec.Diff.NetLOC
	}
	bloatReductionPath := !hasHardFailure && !hasRegression && mg.AllowBloatReduction && netLOC < 0

	insufficientGain := false
	if !hasHardFailure && !hasRegression && !bloatReductionPath {
		for i := range evals {
			em := &evals[i]
			if !em.valid {
				continue
			}
			if em.cmd.MinGain > 0 && em.result.Delta+metricFloatEpsilon < em.cmd.MinGain {
				em.result.Status = StatusFail
				insufficientGain = true
				res.Findings = append(res.Findings, Finding{
					RuleID: RuleMetricsInsufficientGain,
					Message: fmt.Sprintf(
						"metric %q delta %.6g is below min_gain %.6g (baseline=%.6g, candidate=%.6g, direction=%s)",
						em.cmd.ID, em.result.Delta, em.cmd.MinGain, em.result.Baseline, em.result.Candidate, em.cmd.Direction,
					),
				})
			}
		}
	}

	res.Metrics = make([]MetricResult, len(evals))
	for i, em := range evals {
		res.Metrics[i] = em.result
	}

	res.DurationMS = time.Since(start).Milliseconds()
	switch {
	case hasHardFailure || hasRegression || insufficientGain:
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("%d metric violation(s) across %d metric(s)", len(res.Findings), len(mg.Commands))
	case bloatReductionPath:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("%d/%d metric(s) maintained; bloat reduction accepted (net_loc=%d)", len(res.Metrics), len(mg.Commands), netLOC)
	default:
		res.Status = StatusPass
		res.Summary = fmt.Sprintf("%d/%d metric(s) passed", len(res.Metrics), len(mg.Commands))
	}

	return res, nil
}

// OrientedDelta returns the positive-is-better delta according to direction.
func OrientedDelta(direction string, baseline, candidate float64) float64 {
	if direction == contract.DirectionLowerIsBetter {
		return baseline - candidate
	}
	return candidate - baseline
}

// ExtractMetricValue extracts a finite float64 from stdout using either
// mc.JSONPath (dotted path in JSON object) or mc.ParseRegex (RE2 group 1).
func ExtractMetricValue(mc contract.MetricCommand, stdout string) (float64, error) {
	if strings.TrimSpace(mc.JSONPath) != "" {
		return extractJSONPathFloat(stdout, mc.JSONPath)
	}
	if strings.TrimSpace(mc.ParseRegex) != "" {
		re := mc.CompiledRegex
		if re == nil {
			var err error
			re, err = regexp.Compile(mc.ParseRegex)
			if err != nil {
				return 0, fmt.Errorf("compile parse_regex %q: %w", mc.ParseRegex, err)
			}
		}
		return extractRegexFloat(stdout, re, mc.ParseRegex)
	}
	return 0, fmt.Errorf("metric %q has neither json_path nor parse_regex configured", mc.ID)
}

func extractJSONPathFloat(stdout, pathExpr string) (float64, error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return 0, fmt.Errorf("stdout is empty (expected JSON for json_path %q)", pathExpr)
	}

	var cur any
	if err := json.Unmarshal([]byte(trimmed), &cur); err != nil {
		return 0, fmt.Errorf("parse stdout JSON for json_path %q: %w", pathExpr, err)
	}

	segs := strings.Split(pathExpr, ".")
	for idx, seg := range segs {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return 0, fmt.Errorf("json_path %q: key %q not found", pathExpr, strings.Join(segs[:idx+1], "."))
			}
			cur = next
		case []any:
			arrIdx, err := strconv.Atoi(seg)
			if err != nil || arrIdx < 0 || arrIdx >= len(node) {
				return 0, fmt.Errorf("json_path %q: invalid array index %q", pathExpr, seg)
			}
			cur = node[arrIdx]
		default:
			return 0, fmt.Errorf("json_path %q: cannot descend into %T at %q", pathExpr, cur, seg)
		}
	}

	val, ok := cur.(float64)
	if !ok {
		return 0, fmt.Errorf("json_path %q: expected numeric value, got %T", pathExpr, cur)
	}
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, fmt.Errorf("json_path %q: non-finite numeric value %v", pathExpr, val)
	}
	return val, nil
}

func extractRegexFloat(stdout string, re *regexp.Regexp, pattern string) (float64, error) {
	matches := re.FindStringSubmatch(stdout)
	if len(matches) < 2 {
		return 0, fmt.Errorf("parse_regex %q did not match stdout with capturing group 1", pattern)
	}
	val, err := strconv.ParseFloat(strings.TrimSpace(matches[1]), 64)
	if err != nil {
		return 0, fmt.Errorf("parse_regex %q captured %q: %w", pattern, matches[1], err)
	}
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return 0, fmt.Errorf("parse_regex %q captured non-finite float %v", pattern, val)
	}
	return val, nil
}
