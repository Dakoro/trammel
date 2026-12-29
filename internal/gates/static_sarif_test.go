package gates

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/runner"
)

func TestStaticGateSARIFBlockingWarningAdvisoryAndMalformed(t *testing.T) {
	ctx := context.Background()
	wtDir := t.TempDir()
	r := &runner.LocalRunner{}

	makeContract := func(cmds []contract.StaticCommand) *contract.Contract {
		return &contract.Contract{
			SchemaVersion: 1,
			Name:          "sarif-test",
			ResolvedRepo:  wtDir,
			CanonicalRepo: wtDir,
			Env:           contract.Env{Passthrough: []string{"PATH"}},
			Gates: contract.Gates{
				Static: contract.StaticGate{Commands: cmds},
			},
		}
	}

	// 1. Blocking command emitting SARIF with 1 error + 1 warning + 1 note -> gate FAIL,
	//    error is blocking, warning/note are advisory, control chars stripped.
	sarifMixed := `{"version":"2.1.0","runs":[{"results":[` +
		`{"ruleId":"SEC-001","level":"error","message":{"text":"unsafe\ncall\u0007detected"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file://src/app.go"},"region":{"startLine":42}}}]},` +
		`{"ruleId":"STYLE-002","level":"warning","message":{"text":"minor style issue"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/app.go"},"region":{"startLine":10}}}]},` +
		`{"level":"note","message":{"text":"informational note"}}` +
		`]}]}`

	c1 := makeContract([]contract.StaticCommand{
		{
			ID:           "sarif-lint",
			Cmd:          []string{"sh", "-c", "printf '%s' '" + sarifMixed + "'"},
			Timeout:      contract.Duration{Duration: 10 * time.Second, Set: true},
			OutputFormat: contract.StaticOutputSARIF,
		},
	})
	res1, err := (&StaticGate{}).Run(ctx, EvalContext{Contract: c1, WorktreeDir: wtDir, Runner: r})
	if err != nil {
		t.Fatalf("unexpected error on valid SARIF: %v", err)
	}
	if res1.Status != StatusFail {
		t.Fatalf("expected FAIL when SARIF contains level=error, got %s", res1.Status)
	}
	if len(res1.Findings) != 3 {
		t.Fatalf("expected 3 SARIF findings, got %d: %+v", len(res1.Findings), res1.Findings)
	}
	f0 := res1.Findings[0]
	if f0.RuleID != "SEC-001" || f0.Path != "src/app.go" || f0.Line != 42 || f0.Severity != "" {
		t.Fatalf("unexpected blocking finding: %+v", f0)
	}
	if strings.ContainsAny(f0.Message, "\n\x07") || f0.Message != "unsafe calldetected" {
		t.Fatalf("expected sanitized message without control chars, got %q", f0.Message)
	}
	if res1.Findings[1].Severity != contract.SeverityAdvisory || res1.Findings[2].Severity != contract.SeverityAdvisory || res1.Findings[2].RuleID != "sarif.result" {
		t.Fatalf("expected warning/note to be advisory with default rule_id, got %+v", res1.Findings[1:])
	}

	// 2. Blocking command emitting ONLY warning/note (even with non-zero exit code) -> gate PASS with advisory findings.
	sarifWarnOnly := `{"version":"2.1.0","runs":[{"results":[{"ruleId":"W-10","level":"warning","message":{"text":"just a warning"}}]}]}`
	c2 := makeContract([]contract.StaticCommand{
		{
			ID:           "sarif-warn-only",
			Cmd:          []string{"sh", "-c", "printf '%s' '" + sarifWarnOnly + "'; exit 1"},
			Timeout:      contract.Duration{Duration: 10 * time.Second, Set: true},
			OutputFormat: contract.StaticOutputSARIF,
		},
	})
	res2, err := (&StaticGate{}).Run(ctx, EvalContext{Contract: c2, WorktreeDir: wtDir, Runner: r})
	if err != nil {
		t.Fatalf("unexpected error on warning-only SARIF: %v", err)
	}
	if res2.Status != StatusPass || len(res2.Findings) != 1 || res2.Findings[0].Severity != contract.SeverityAdvisory {
		t.Fatalf("expected PASS with 1 advisory finding, got status=%s findings=%+v", res2.Status, res2.Findings)
	}

	// 3. Command with severity="advisory" emitting level="error" -> gate PASS, finding marked advisory.
	c3 := makeContract([]contract.StaticCommand{
		{
			ID:           "sarif-advisory",
			Cmd:          []string{"sh", "-c", "printf '%s' '" + sarifMixed + "'"},
			Timeout:      contract.Duration{Duration: 10 * time.Second, Set: true},
			Severity:     contract.SeverityAdvisory,
			OutputFormat: contract.StaticOutputSARIF,
		},
	})
	res3, err := (&StaticGate{}).Run(ctx, EvalContext{Contract: c3, WorktreeDir: wtDir, Runner: r})
	if err != nil {
		t.Fatalf("unexpected error on advisory SARIF: %v", err)
	}
	if res3.Status != StatusPass {
		t.Fatalf("expected PASS when command severity=advisory, got %s", res3.Status)
	}
	for _, f := range res3.Findings {
		if f.Severity != contract.SeverityAdvisory {
			t.Fatalf("expected all findings advisory under severity=advisory, got %+v", f)
		}
	}

	// 4. Malformed JSON or empty stdout on output_format="sarif" -> fail-closed error even when exit 0.
	for name, cmdStr := range map[string]string{
		"malformed_json": "printf '{not valid json'",
		"empty_stdout":   "true",
		"missing_runs":   "printf '{\"version\":\"2.1.0\"}'",
	} {
		t.Run(name, func(t *testing.T) {
			cBad := makeContract([]contract.StaticCommand{
				{
					ID:           "sarif-bad",
					Cmd:          []string{"sh", "-c", cmdStr},
					Timeout:      contract.Duration{Duration: 10 * time.Second, Set: true},
					OutputFormat: contract.StaticOutputSARIF,
				},
			})
			_, err := (&StaticGate{}).Run(ctx, EvalContext{Contract: cBad, WorktreeDir: wtDir, Runner: r})
			if err == nil {
				t.Fatalf("expected fail-closed error for %s SARIF output", name)
			}
		})
	}

	// 5. Contract loader rejects invalid output_format fail-closed.
	hostDir := t.TempDir()
	badToml := filepath.Join(hostDir, "bad.toml")
	if err := os.WriteFile(badToml, []byte(`
schema_version = 1
name = "bad-sarif"
repo = "`+filepath.ToSlash(wtDir)+`"
base_ref = "main"

[[gates.static.commands]]
id = "bad-fmt"
cmd = ["true"]
output_format = "xml"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := contract.Load(badToml, contract.LoadOptions{}); err == nil || !strings.Contains(err.Error(), "output_format") {
		t.Fatalf("expected contract.Load to reject invalid output_format, got %v", err)
	}
}
