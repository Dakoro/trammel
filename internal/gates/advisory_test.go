package gates

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/runner"
)

func TestStaticGateAdvisoryPassAndNoFailFast(t *testing.T) {
	wtDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wtDir, "app.go"), []byte("package app\n// TODO: polish later\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(wtDir, "blocking_ran.marker")

	c := &contract.Contract{
		Gates: contract.Gates{
			Static: contract.StaticGate{
				Regex: []contract.RegexRule{
					{
						ID:        "adv-todo",
						AppliesTo: []string{"**/*.go"},
						Forbid:    `TODO`,
						Reason:    "consider resolving TODO",
						Severity:  contract.SeverityAdvisory,
						Compiled:  regexp.MustCompile(`TODO`),
					},
				},
				Commands: []contract.StaticCommand{
					{
						ID:       "adv-lint",
						Cmd:      []string{"sh", "-c", "echo 'advisory diagnostic output' >&2; exit 1"},
						Severity: contract.SeverityAdvisory,
					},
					{
						ID:  "blocking-after-advisory",
						Cmd: []string{"sh", "-c", "touch " + markerPath},
					},
				},
			},
		},
	}

	res, err := (&StaticGate{}).Run(context.Background(), EvalContext{
		Contract:    c,
		WorktreeDir: wtDir,
		Diff:        &gitwt.Diff{},
		Runner:      runner.NewLocalRunner(),
		KeepGoing:   false, // Fail-fast enabled, yet advisory failure must NOT stop next command!
	})
	if err != nil {
		t.Fatalf("StaticGate.Run error: %v", err)
	}
	if res.Status != StatusPass {
		t.Fatalf("expected static gate PASS with advisory warnings only, got %s (%s)", res.Status, res.Summary)
	}
	if !strings.Contains(res.Summary, "2 advisory warning(s)") {
		t.Fatalf("expected summary to report 2 advisory warning(s), got %q", res.Summary)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("expected blocking command after advisory command to execute despite KeepGoing=false: %v", err)
	}
	if len(res.Commands) != 2 {
		t.Fatalf("expected 2 executed commands, got %d", len(res.Commands))
	}
	if res.Commands[0].ID != "adv-lint" || res.Commands[0].Severity != contract.SeverityAdvisory || res.Commands[0].Status != StatusFail {
		t.Fatalf("unexpected advisory command outcome: %+v", res.Commands[0])
	}
	if !strings.Contains(res.Commands[0].Stderr, "advisory diagnostic output") {
		t.Fatalf("expected advisory stderr preserved, got %q", res.Commands[0].Stderr)
	}
	if res.Commands[1].ID != "blocking-after-advisory" || res.Commands[1].Severity != "" || res.Commands[1].Status != StatusPass {
		t.Fatalf("unexpected blocking command outcome: %+v", res.Commands[1])
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 advisory findings, got %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if f.Severity != contract.SeverityAdvisory {
			t.Errorf("expected finding %q to have severity=advisory, got %q", f.RuleID, f.Severity)
		}
	}
}

func TestStaticGateBlockingFailsAlongsideAdvisory(t *testing.T) {
	wtDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wtDir, "app.go"), []byte("package app\n// TODO: minor\n// FORBIDDEN_BLOCK\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	c := &contract.Contract{
		Gates: contract.Gates{
			Static: contract.StaticGate{
				Regex: []contract.RegexRule{
					{
						ID:        "adv-todo",
						AppliesTo: []string{"**/*.go"},
						Forbid:    `TODO`,
						Reason:    "advisory TODO",
						Severity:  contract.SeverityAdvisory,
						Compiled:  regexp.MustCompile(`TODO`),
					},
					{
						ID:        "blk-forbidden",
						AppliesTo: []string{"**/*.go"},
						Forbid:    `FORBIDDEN_BLOCK`,
						Reason:    "blocking token",
						Severity:  contract.SeverityBlocking,
						Compiled:  regexp.MustCompile(`FORBIDDEN_BLOCK`),
					},
				},
			},
		},
	}

	res, err := (&StaticGate{}).Run(context.Background(), EvalContext{
		Contract:    c,
		WorktreeDir: wtDir,
		Diff:        &gitwt.Diff{},
		Runner:      runner.NewLocalRunner(),
		KeepGoing:   false,
	})
	if err != nil {
		t.Fatalf("StaticGate.Run error: %v", err)
	}
	if res.Status != StatusFail {
		t.Fatalf("expected FAIL when blocking rule fails alongside advisory, got %s", res.Status)
	}
	if !strings.Contains(res.Summary, "1 static violation(s)") || !strings.Contains(res.Summary, "1 advisory warning(s)") {
		t.Fatalf("unexpected summary: %q", res.Summary)
	}
}
