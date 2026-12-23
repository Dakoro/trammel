package canary

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
)

func initCanaryRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@example.com")
	mustGit("config", "user.name", "Test")

	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "file.txt")
	mustGit("commit", "-m", "init")
	return repo
}

func TestCanaryFailsWhenMutationPasses(t *testing.T) {
	repo := initCanaryRepo(t)
	c := &contract.Contract{
		SchemaVersion: 1,
		Name:          "missed-canary",
		CanonicalRepo: repo,
		BaseRef:       "main",
		Canaries: []contract.Canary{
			{
				Name:           "should-fail-scope",
				ExpectGateFail: contract.GateScope,
				Mutation: contract.Mutation{
					Kind:    contract.MutationAppendFile,
					Path:    "file.txt",
					Content: "extra\n",
				},
			},
		},
	}

	alwaysPass := func(_ context.Context, _ *contract.Contract, _ []byte) (report.Verdict, error) {
		return report.Verdict{Status: report.VerdictPass}, nil
	}

	rep, err := Run(context.Background(), c, alwaysPass)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if rep.Status != StatusFail {
		t.Fatalf("expected StatusFail when canary passes, got %+v", rep)
	}
	if len(rep.Canaries) != 1 || rep.Canaries[0].Status != CanaryMissed {
		t.Fatalf("expected MISSED canary, got %+v", rep.Canaries)
	}
}

func TestCanaryFailsOnWrongGateOrWrongRuleID(t *testing.T) {
	repo := initCanaryRepo(t)
	c := &contract.Contract{
		SchemaVersion: 1,
		Name:          "mismatch-canary",
		CanonicalRepo: repo,
		BaseRef:       "main",
		Canaries: []contract.Canary{
			{
				Name:           "wrong-gate",
				ExpectGateFail: contract.GateStatic,
				Mutation: contract.Mutation{
					Kind:    contract.MutationAppendFile,
					Path:    "file.txt",
					Content: "x\n",
				},
			},
			{
				Name:           "wrong-rule",
				ExpectGateFail: contract.GateScope,
				ExpectRuleID:   "scope.deny_write",
				Mutation: contract.Mutation{
					Kind:    contract.MutationDeleteFile,
					Path:    "file.txt",
				},
			},
		},
	}

	stubVerify := func(_ context.Context, _ *contract.Contract, rawDiff []byte) (report.Verdict, error) {
		if len(rawDiff) == 0 {
			return report.Verdict{Status: report.VerdictPass}, nil
		}
		return report.Verdict{
			Status: report.VerdictFail,
			Gates: []gates.Result{
				{
					Name:   contract.GateScope,
					Status: gates.StatusFail,
					Findings: []gates.Finding{
						{RuleID: "scope.allow_write", Message: "outside allow_write"},
					},
				},
			},
		}, nil
	}

	rep, err := Run(context.Background(), c, stubVerify)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if rep.Status != StatusFail {
		t.Fatalf("expected StatusFail on mismatched gate/rule, got %+v", rep)
	}
	for _, r := range rep.Canaries {
		if r.Status != CanaryMismatch {
			t.Errorf("expected MISMATCH for %s, got %+v", r.Name, r)
		}
	}
}

func TestCanaryFailsWhenBaselineFails(t *testing.T) {
	repo := initCanaryRepo(t)
	c := &contract.Contract{
		SchemaVersion: 1,
		Name:          "broken-baseline",
		CanonicalRepo: repo,
		BaseRef:       "main",
	}

	failBaseline := func(_ context.Context, _ *contract.Contract, _ []byte) (report.Verdict, error) {
		return report.Verdict{
			Status: report.VerdictFail,
			Gates: []gates.Result{
				{Name: contract.GateFrozen, Status: gates.StatusFail},
			},
		}, nil
	}

	rep, err := Run(context.Background(), c, failBaseline)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if rep.Status != StatusFail || rep.BaselineStatus != report.VerdictFail {
		t.Fatalf("expected baseline failure -> StatusFail, got %+v", rep)
	}
}
