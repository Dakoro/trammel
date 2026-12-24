package gates

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/runner"
)

func TestExtractMetricValueJSONAndRegex(t *testing.T) {
	// Nested JSON path
	v, err := ExtractMetricValue(contract.MetricCommand{
		ID:       "p99",
		JSONPath: "summary.latency.p99_ms",
	}, `{"summary":{"latency":{"p99_ms": 42.75}}}`)
	if err != nil {
		t.Fatalf("json_path extract failed: %v", err)
	}
	if math.Abs(v-42.75) > 1e-9 {
		t.Fatalf("got %v, want 42.75", v)
	}

	// Missing JSON key -> error
	if _, err := ExtractMetricValue(contract.MetricCommand{
		ID:       "missing",
		JSONPath: "summary.missing",
	}, `{"summary":{}}`); err == nil {
		t.Fatalf("expected error on missing json_path key")
	}

	// Non-numeric JSON value -> error
	if _, err := ExtractMetricValue(contract.MetricCommand{
		ID:       "str",
		JSONPath: "summary.val",
	}, `{"summary":{"val":"not-a-number"}}`); err == nil {
		t.Fatalf("expected error on non-numeric json_path value")
	}

	// Regex capturing group 1
	v, err = ExtractMetricValue(contract.MetricCommand{
		ID:            "score",
		ParseRegex:    `score=([0-9]+(?:\.[0-9]+)?)`,
		CompiledRegex: regexp.MustCompile(`score=([0-9]+(?:\.[0-9]+)?)`),
	}, "run complete\nscore=98.25 pts\n")
	if err != nil {
		t.Fatalf("parse_regex extract failed: %v", err)
	}
	if math.Abs(v-98.25) > 1e-9 {
		t.Fatalf("got %v, want 98.25", v)
	}

	// Regex no match -> error
	if _, err := ExtractMetricValue(contract.MetricCommand{
		ID:            "nomatch",
		ParseRegex:    `score=([0-9]+)`,
		CompiledRegex: regexp.MustCompile(`score=([0-9]+)`),
	}, "nothing here"); err == nil {
		t.Fatalf("expected error when parse_regex does not match")
	}
}

func TestMetricsGateBloatReductionAntiChurnAndRegression(t *testing.T) {
	repoDir := t.TempDir()
	baseDir := t.TempDir()
	candDir := t.TempDir()

	writeVal := func(dir, jsonBody, txtBody string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "metric.json"), []byte(jsonBody), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "metric.txt"), []byte(txtBody), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	makeContract := func(allowBloat bool) *contract.Contract {
		return &contract.Contract{
			CanonicalRepo: repoDir,
			Env: contract.Env{
				Set: map[string]string{
					"METRIC_DIR": "${WORKTREE}",
					"REPO_ROOT":  "${REPO}",
				},
			},
			Gates: contract.Gates{
				Metrics: contract.MetricsGate{
					AllowBloatReduction: allowBloat,
					Commands: []contract.MetricCommand{
						{
							ID:            "p99",
							Cmd:           []string{"sh", "-c", `cat "$METRIC_DIR/metric.json"`},
							JSONPath:      "summary.p99_ms",
							Direction:     contract.DirectionLowerIsBetter,
							MinGain:       1.0,
							MaxRegression: 0.5,
						},
						{
							ID:            "score",
							Cmd:           []string{"sh", "-c", `cat "${WORKTREE}/metric.txt"`},
							ParseRegex:    `score=([0-9]+(?:\.[0-9]+)?)`,
							CompiledRegex: regexp.MustCompile(`score=([0-9]+(?:\.[0-9]+)?)`),
							Direction:     contract.DirectionHigherIsBetter,
							MinGain:       1.0,
							MaxRegression: 0.5,
						},
					},
				},
			},
		}
	}

	t.Run("gain meets min_gain -> PASS", func(t *testing.T) {
		writeVal(baseDir, `{"summary":{"p99_ms": 100.0}}`, "score=80.0\n")
		writeVal(candDir, `{"summary":{"p99_ms": 98.0}}`, "score=82.5\n")
		res, err := (&MetricsGate{}).Run(context.Background(), EvalContext{
			Contract:            makeContract(true),
			WorktreeDir:         candDir,
			BaselineWorktreeDir: baseDir,
			Diff:                &gitwt.Diff{NetLOC: 10},
			Runner:              runner.NewLocalRunner(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusPass || len(res.Metrics) != 2 {
			t.Fatalf("expected PASS with 2 metrics, got %+v", res)
		}
		if math.Abs(res.Metrics[0].Delta-2.0) > 1e-9 || math.Abs(res.Metrics[1].Delta-2.5) > 1e-9 {
			t.Fatalf("unexpected oriented deltas: %+v", res.Metrics)
		}
	})

	t.Run("anti-churn rejects insufficient gain when net_loc >= 0", func(t *testing.T) {
		writeVal(baseDir, `{"summary":{"p99_ms": 100.0}}`, "score=80.0\n")
		writeVal(candDir, `{"summary":{"p99_ms": 99.6}}`, "score=80.2\n") // gains 0.4 and 0.2 (< min_gain 1.0)
		res, err := (&MetricsGate{}).Run(context.Background(), EvalContext{
			Contract:            makeContract(true),
			WorktreeDir:         candDir,
			BaselineWorktreeDir: baseDir,
			Diff:                &gitwt.Diff{NetLOC: 5},
			Runner:              runner.NewLocalRunner(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusFail || !hasRule(res.Findings, RuleMetricsInsufficientGain) {
			t.Fatalf("expected FAIL with %s, got %+v", RuleMetricsInsufficientGain, res)
		}
	})

	t.Run("anti-bloat accepts net_loc < 0 when no regression > max_regression", func(t *testing.T) {
		writeVal(baseDir, `{"summary":{"p99_ms": 100.0}}`, "score=80.0\n")
		writeVal(candDir, `{"summary":{"p99_ms": 100.3}}`, "score=79.7\n") // delta -0.3 within max_regression 0.5
		res, err := (&MetricsGate{}).Run(context.Background(), EvalContext{
			Contract:            makeContract(true),
			WorktreeDir:         candDir,
			BaselineWorktreeDir: baseDir,
			Diff:                &gitwt.Diff{NetLOC: -12},
			Runner:              runner.NewLocalRunner(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusPass {
			t.Fatalf("expected anti-bloat PASS, got %+v", res)
		}
	})

	t.Run("regression > max_regression fails even with net_loc < 0", func(t *testing.T) {
		writeVal(baseDir, `{"summary":{"p99_ms": 100.0}}`, "score=80.0\n")
		writeVal(candDir, `{"summary":{"p99_ms": 101.0}}`, "score=80.0\n") // delta -1.0 < -0.5
		res, err := (&MetricsGate{}).Run(context.Background(), EvalContext{
			Contract:            makeContract(true),
			WorktreeDir:         candDir,
			BaselineWorktreeDir: baseDir,
			Diff:                &gitwt.Diff{NetLOC: -20},
			Runner:              runner.NewLocalRunner(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusFail || !hasRule(res.Findings, RuleMetricsRegression) {
			t.Fatalf("expected FAIL with %s, got %+v", RuleMetricsRegression, res)
		}
	})
}
