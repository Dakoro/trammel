package gates

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/runner"
)

func TestHermeticityForbidIgnoredArtifacts(t *testing.T) {
	repoDir := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@trammel.local")
	mustGit("config", "user.name", "Trammel Test")
	if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("__pycache__/\n*.pyc\n.pytest_cache/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "app.py"), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", ".")
	mustGit("commit", "-m", "initial")

	ctx := context.Background()
	c := &contract.Contract{
		Name:          "py-hermetic",
		ResolvedRepo:  repoDir,
		CanonicalRepo: repoDir,
		Gates: contract.Gates{
			Frozen: []contract.CommandRule{
				{
					ID:  "make-pycache",
					Cmd: []string{"sh", "-c", "mkdir -p __pycache__ && echo bytecode > __pycache__/app.cpython-312.pyc"},
				},
			},
			Hermeticity: contract.HermeticityGate{
				ForbidUntracked:        true,
				ForbidIgnoredArtifacts: true,
			},
		},
	}

	snap, err := CaptureHermeticitySnapshot(ctx, repoDir, c)
	if err != nil {
		t.Fatalf("CaptureHermeticitySnapshot: %v", err)
	}

	ec := EvalContext{
		Contract:    c,
		WorktreeDir: repoDir,
		Runner:      runner.NewLocalRunner(),
		Hermeticity: snap,
	}

	// Before running frozen command, hermeticity passes.
	resClean, err := (&HermeticityGate{}).Run(ctx, ec)
	if err != nil {
		t.Fatalf("HermeticityGate clean: %v", err)
	}
	if resClean.Status != StatusPass {
		t.Fatalf("expected PASS on clean worktree, got %+v", resClean)
	}

	// Run frozen command that creates an ignored __pycache__/ artifact.
	frozenRes, err := (&FrozenGate{}).Run(ctx, ec)
	if err != nil || frozenRes.Status != StatusPass {
		t.Fatalf("FrozenGate: res=%+v err=%v", frozenRes, err)
	}

	// HermeticityGate must detect the new ignored artifact and FAIL with hermeticity.ignored_artifact.
	resDirty, err := (&HermeticityGate{}).Run(ctx, ec)
	if err != nil {
		t.Fatalf("HermeticityGate dirty: %v", err)
	}
	if resDirty.Status != StatusFail {
		t.Fatalf("expected FAIL when ignored artifact created, got %+v", resDirty)
	}
	foundRule := false
	for _, f := range resDirty.Findings {
		if f.RuleID == RuleHermeticityIgnoredArtifact {
			foundRule = true
		}
	}
	if !foundRule {
		t.Fatalf("expected finding with rule_id=%q, got %+v", RuleHermeticityIgnoredArtifact, resDirty.Findings)
	}

	// With ForbidIgnoredArtifacts=false, the same ignored artifact must NOT fail hermeticity.
	c.Gates.Hermeticity.ForbidIgnoredArtifacts = false
	resAllowIgnored, err := (&HermeticityGate{}).Run(ctx, ec)
	if err != nil {
		t.Fatalf("HermeticityGate allow ignored: %v", err)
	}
	if resAllowIgnored.Status != StatusPass {
		t.Fatalf("expected PASS when forbid_ignored_artifacts=false, got %+v", resAllowIgnored)
	}
}
