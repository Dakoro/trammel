package canary

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestCanaryConcurrentJobsParallelismAndDeterministicOrder(t *testing.T) {
	repo := initCanaryRepo(t)
	canaries := []contract.Canary{
		{
			Name:           "c0-slowest",
			ExpectGateFail: contract.GateScope,
			ExpectRuleID:   "scope.deny_write",
			Mutation:       contract.Mutation{Kind: contract.MutationPatch, Content: "c0"},
		},
		{
			Name:           "c1-slow",
			ExpectGateFail: contract.GateScope,
			ExpectRuleID:   "scope.deny_write",
			Mutation:       contract.Mutation{Kind: contract.MutationPatch, Content: "c1"},
		},
		{
			Name:           "c2-medium",
			ExpectGateFail: contract.GateScope,
			ExpectRuleID:   "scope.deny_write",
			Mutation:       contract.Mutation{Kind: contract.MutationPatch, Content: "c2"},
		},
		{
			Name:           "c3-fastest",
			ExpectGateFail: contract.GateScope,
			ExpectRuleID:   "scope.deny_write",
			Mutation:       contract.Mutation{Kind: contract.MutationPatch, Content: "c3"},
		},
	}
	c := &contract.Contract{
		SchemaVersion: 1,
		Name:          "parallel-order",
		CanonicalRepo: repo,
		BaseRef:       "main",
		Canaries:      canaries,
	}

	delays := map[string]time.Duration{
		"":   90 * time.Millisecond,
		"c0": 140 * time.Millisecond,
		"c1": 110 * time.Millisecond,
		"c2": 70 * time.Millisecond,
		"c3": 30 * time.Millisecond,
	}

	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		evMu        sync.Mutex
		events      []ProgressEvent
	)

	verifyFn := func(_ context.Context, _ *contract.Contract, rawDiff []byte) (report.Verdict, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		key := string(rawDiff)
		time.Sleep(delays[key])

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
						{RuleID: "scope.deny_write", Message: "denied"},
					},
				},
			},
		}, nil
	}

	start := time.Now()
	rep, err := RunWithOptions(context.Background(), c, verifyFn, Options{
		Jobs: 4,
		OnProgress: func(ev ProgressEvent) {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		},
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunWithOptions error: %v", err)
	}
	if rep.Status != StatusPass || rep.BaselineStatus != report.VerdictPass {
		t.Fatalf("expected PASS report, got %+v", rep)
	}
	if got := maxInFlight.Load(); got < 2 {
		t.Fatalf("expected concurrent execution with maxInFlight >= 2, got %d", got)
	}
	// Sequential sum is 440ms; with 4 workers wall time should be well below 350ms.
	if elapsed >= 380*time.Millisecond {
		t.Errorf("expected parallel wall-time speedup (<380ms vs 440ms sequential), took %v", elapsed)
	}

	// Declaration order MUST be preserved regardless of inverted completion times.
	wantOrder := []string{"c0-slowest", "c1-slow", "c2-medium", "c3-fastest"}
	if len(rep.Canaries) != len(wantOrder) {
		t.Fatalf("expected %d canary results, got %d", len(wantOrder), len(rep.Canaries))
	}
	for i, want := range wantOrder {
		if rep.Canaries[i].Name != want || rep.Canaries[i].Status != CanaryCaught {
			t.Errorf("canaries[%d] = (%q, %s), want (%q, CAUGHT)", i, rep.Canaries[i].Name, rep.Canaries[i].Status, want)
		}
	}

	// Progress events must be strictly monotonic 1..5.
	if len(events) != 5 {
		t.Fatalf("expected 5 progress events (baseline + 4 canaries), got %d", len(events))
	}
	for i, ev := range events {
		if ev.Completed != i+1 || ev.Total != 5 {
			t.Errorf("progress[%d] = %d/%d, want %d/5", i, ev.Completed, ev.Total, i+1)
		}
	}
}

func TestCanaryForbidHostPathsForcesSequential(t *testing.T) {
	repo := initCanaryRepo(t)
	c := &contract.Contract{
		SchemaVersion: 1,
		Name:          "host-path-serial",
		CanonicalRepo: repo,
		BaseRef:       "main",
		Gates: contract.Gates{
			Hermeticity: contract.HermeticityGate{
				ForbidHostPaths: []string{"/tmp/nonexistent-trammel-host-guard"},
			},
		},
		Canaries: []contract.Canary{
			{
				Name:           "a",
				ExpectGateFail: contract.GateScope,
				Mutation:       contract.Mutation{Kind: contract.MutationPatch, Content: "a"},
			},
			{
				Name:           "b",
				ExpectGateFail: contract.GateScope,
				Mutation:       contract.Mutation{Kind: contract.MutationPatch, Content: "b"},
			},
			{
				Name:           "c",
				ExpectGateFail: contract.GateScope,
				Mutation:       contract.Mutation{Kind: contract.MutationPatch, Content: "c"},
			},
		},
	}

	var inFlight, maxInFlight atomic.Int32
	verifyFn := func(_ context.Context, _ *contract.Contract, rawDiff []byte) (report.Verdict, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		time.Sleep(25 * time.Millisecond)

		if len(rawDiff) == 0 {
			return report.Verdict{Status: report.VerdictPass}, nil
		}
		return report.Verdict{
			Status: report.VerdictFail,
			Gates:  []gates.Result{{Name: contract.GateScope, Status: gates.StatusFail}},
		}, nil
	}

	rep, err := RunWithOptions(context.Background(), c, verifyFn, Options{Jobs: 4})
	if err != nil {
		t.Fatalf("RunWithOptions error: %v", err)
	}
	if rep.Status != StatusPass {
		t.Fatalf("expected PASS, got %+v", rep)
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("expected forbid_host_paths to force maxInFlight=1, got %d", got)
	}
}

func TestCanarySelectOnlyAndSkipBaseline(t *testing.T) {
	repo := initCanaryRepo(t)
	c := &contract.Contract{
		SchemaVersion: 1,
		Name:          "only-and-skip",
		CanonicalRepo: repo,
		BaseRef:       "main",
		Canaries: []contract.Canary{
			{Name: "first", ExpectGateFail: contract.GateScope, Mutation: contract.Mutation{Kind: contract.MutationPatch, Content: "first"}},
			{Name: "second", ExpectGateFail: contract.GateScope, Mutation: contract.Mutation{Kind: contract.MutationPatch, Content: "second"}},
			{Name: "third", ExpectGateFail: contract.GateScope, Mutation: contract.Mutation{Kind: contract.MutationPatch, Content: "third"}},
		},
	}

	var baselineCalled atomic.Bool
	verifyFn := func(_ context.Context, _ *contract.Contract, rawDiff []byte) (report.Verdict, error) {
		if len(rawDiff) == 0 {
			baselineCalled.Store(true)
			return report.Verdict{Status: report.VerdictPass}, nil
		}
		return report.Verdict{
			Status: report.VerdictFail,
			Gates:  []gates.Result{{Name: contract.GateScope, Status: gates.StatusFail}},
		}, nil
	}

	// Pass --only in reverse order ("third", "first") -> report must keep contract order ("first", "third").
	rep, err := RunWithOptions(context.Background(), c, verifyFn, Options{
		Jobs:         2,
		Only:         []string{"third", "first"},
		SkipBaseline: true,
	})
	if err != nil {
		t.Fatalf("RunWithOptions error: %v", err)
	}
	if baselineCalled.Load() {
		t.Fatal("baseline should not have been executed when SkipBaseline=true")
	}
	if rep.Status != StatusPass || rep.BaselineStatus != BaselineSkipped {
		t.Fatalf("expected PASS with BaselineStatus=SKIPPED, got %+v", rep)
	}
	if len(rep.Canaries) != 2 || rep.Canaries[0].Name != "first" || rep.Canaries[1].Name != "third" {
		t.Fatalf("expected [first, third] in contract order, got %+v", rep.Canaries)
	}

	// Unknown canary name must fail with clear error.
	_, err = RunWithOptions(context.Background(), c, verifyFn, Options{
		Only: []string{"first", "nonexistent"},
	})
	if err == nil || !strings.Contains(err.Error(), "nonexistent") {
		t.Fatalf("expected error mentioning nonexistent, got %v", err)
	}
}
