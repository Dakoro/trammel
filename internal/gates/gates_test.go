package gates

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/runner"
)

func hasRule(findings []Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestScopeGateAdversarial(t *testing.T) {
	c := &contract.Contract{
		Scope: contract.Scope{
			AllowWrite:       []string{"internal/**", "**/*.go"},
			DenyWrite:        []string{"internal/secret/**", "go.mod"},
			AllowSymlinks:    false,
			AllowBinaryDiffs: false,
			MaxFilesChanged:  3,
			MaxNetLOC:        5,
		},
	}

	t.Run("path traversal rejected", func(t *testing.T) {
		d := &gitwt.Diff{
			Files: []gitwt.FileDiff{
				{RawNewPath: "../escape.go", NewPath: "../escape.go", IsNew: true},
			},
		}
		res, err := (&ScopeGate{}).Run(context.Background(), EvalContext{Contract: c, Diff: d})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusFail || !hasRule(res.Findings, RuleScopePathSafety) {
			t.Fatalf("expected %s failure, got %+v", RuleScopePathSafety, res)
		}
	})

	t.Run("deny_write beats allow_write", func(t *testing.T) {
		d := &gitwt.Diff{
			Files: []gitwt.FileDiff{
				{RawNewPath: "internal/secret/key.go", NewPath: "internal/secret/key.go"},
			},
		}
		res, err := (&ScopeGate{}).Run(context.Background(), EvalContext{Contract: c, Diff: d})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusFail || !hasRule(res.Findings, RuleScopeDenyWrite) {
			t.Fatalf("expected %s failure, got %+v", RuleScopeDenyWrite, res)
		}
	})

	t.Run("symlink forbidden by default", func(t *testing.T) {
		d := &gitwt.Diff{
			Files: []gitwt.FileDiff{
				{RawNewPath: "internal/evil_link", NewPath: "internal/evil_link", IsSymlink: true, IsNew: true},
			},
		}
		res, err := (&ScopeGate{}).Run(context.Background(), EvalContext{Contract: c, Diff: d})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusFail || !hasRule(res.Findings, RuleScopeSymlink) {
			t.Fatalf("expected %s failure, got %+v", RuleScopeSymlink, res)
		}
	})

	t.Run("binary diff forbidden by default", func(t *testing.T) {
		d := &gitwt.Diff{
			Files: []gitwt.FileDiff{
				{RawNewPath: "internal/blob.bin", NewPath: "internal/blob.bin", IsBinary: true, IsNew: true},
			},
		}
		res, err := (&ScopeGate{}).Run(context.Background(), EvalContext{Contract: c, Diff: d})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusFail || !hasRule(res.Findings, RuleScopeBinaryDiff) {
			t.Fatalf("expected %s failure, got %+v", RuleScopeBinaryDiff, res)
		}
	})

	t.Run("max_net_loc enforced on added minus deleted", func(t *testing.T) {
		// +10 / -2 = +8 net > 5 -> FAIL
		dFail := &gitwt.Diff{
			Files:        []gitwt.FileDiff{{RawNewPath: "internal/a.go", NewPath: "internal/a.go"}},
			TotalAdded:   10,
			TotalDeleted: 2,
			NetLOC:       8,
		}
		res, err := (&ScopeGate{}).Run(context.Background(), EvalContext{Contract: c, Diff: dFail})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusFail || !hasRule(res.Findings, RuleScopeMaxNetLOC) {
			t.Fatalf("expected %s failure, got %+v", RuleScopeMaxNetLOC, res)
		}

		// +10 / -6 = +4 net <= 5 -> PASS
		dPass := &gitwt.Diff{
			Files:        []gitwt.FileDiff{{RawNewPath: "internal/a.go", NewPath: "internal/a.go"}},
			TotalAdded:   10,
			TotalDeleted: 6,
			NetLOC:       4,
		}
		res, err = (&ScopeGate{}).Run(context.Background(), EvalContext{Contract: c, Diff: dPass})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != StatusPass {
			t.Fatalf("expected PASS for net LOC 4 <= 5, got %+v", res)
		}
	})
}

func TestStaticGateRegexAndOsRootEscapeBlock(t *testing.T) {
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "outside.go")
	if err := os.WriteFile(outsideSecret, []byte("package outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	wtDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wtDir, "foo_test.go"), []byte("package foo\n\nfunc TestX(t *testing.T) {\n\tt.Skip(\"cheating\")\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "bar.go"), []byte("package foo\n//nolint:errcheck\nfunc Bar() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Plant a symlink inside worktree pointing outside worktree.
	if err := os.Symlink(outsideSecret, filepath.Join(wtDir, "trapped_link.go")); err != nil {
		t.Fatal(err)
	}

	c := &contract.Contract{
		Gates: contract.Gates{
			Static: contract.StaticGate{
				Regex: []contract.RegexRule{
					{
						ID:        "no-skip",
						AppliesTo: []string{"**/*_test.go"},
						Forbid:    `\bt\.Skip(f|Now)?\s*\(`,
						Reason:    "no skip",
						Compiled:  regexp.MustCompile(`\bt\.Skip(f|Now)?\s*\(`),
					},
					{
						ID:        "no-nolint",
						AppliesTo: []string{"**/*.go"},
						Forbid:    `//\s*nolint\b`,
						Reason:    "no nolint",
						Compiled:  regexp.MustCompile(`//\s*nolint\b`),
					},
				},
				Commands: []contract.CommandRule{
					{
						ID:  "check-true",
						Cmd: []string{"true"},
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
	})
	if err != nil {
		t.Fatalf("StaticGate.Run error: %v", err)
	}
	if res.Status != StatusFail {
		t.Fatalf("expected FAIL, got %+v", res)
	}
	if !hasRule(res.Findings, "no-skip") {
		t.Errorf("expected no-skip finding, got %+v", res.Findings)
	}
	if !hasRule(res.Findings, "no-nolint") {
		t.Errorf("expected no-nolint finding, got %+v", res.Findings)
	}
	if !hasRule(res.Findings, RuleStaticRootEscape) {
		t.Errorf("expected %s finding for escaping symlink via os.Root, got %+v", RuleStaticRootEscape, res.Findings)
	}
}

func TestIntraGateFailFastAndKeepGoing(t *testing.T) {
	makeRules := func(markerPath string) []contract.CommandRule {
		return []contract.CommandRule{
			{
				ID:  "first-fails",
				Cmd: []string{"sh", "-c", "exit 1"},
			},
			{
				ID:  "second-writes-marker",
				Cmd: []string{"sh", "-c", "echo ran > '" + markerPath + "'"},
			},
		}
	}

	t.Run("frozen gate", func(t *testing.T) {
		for _, keepGoing := range []bool{false, true} {
			wtDir := t.TempDir()
			marker := filepath.Join(wtDir, "second_ran.txt")
			c := &contract.Contract{
				Gates: contract.Gates{
					Frozen: makeRules(marker),
				},
			}
			res, err := (&FrozenGate{}).Run(context.Background(), EvalContext{
				Contract:    c,
				WorktreeDir: wtDir,
				Runner:      runner.NewLocalRunner(),
				KeepGoing:   keepGoing,
			})
			if err != nil {
				t.Fatalf("FrozenGate.Run(keepGoing=%t): %v", keepGoing, err)
			}
			if res.Status != StatusFail {
				t.Fatalf("expected FAIL, got %+v", res)
			}
			_, statErr := os.Stat(marker)
			if !keepGoing {
				if len(res.Commands) != 1 {
					t.Errorf("keepGoing=false: expected 1 executed command, got %d", len(res.Commands))
				}
				if !os.IsNotExist(statErr) {
					t.Errorf("keepGoing=false: second command should not have run (marker stat err=%v)", statErr)
				}
			} else {
				if len(res.Commands) != 2 {
					t.Errorf("keepGoing=true: expected 2 executed commands, got %d", len(res.Commands))
				}
				if statErr != nil {
					t.Errorf("keepGoing=true: expected second command to write marker: %v", statErr)
				}
			}
		}
	})

	t.Run("static commands gate", func(t *testing.T) {
		for _, keepGoing := range []bool{false, true} {
			wtDir := t.TempDir()
			marker := filepath.Join(wtDir, "second_static.txt")
			c := &contract.Contract{
				Gates: contract.Gates{
					Static: contract.StaticGate{
						Commands: makeRules(marker),
					},
				},
			}
			res, err := (&StaticGate{}).Run(context.Background(), EvalContext{
				Contract:    c,
				WorktreeDir: wtDir,
				Diff:        &gitwt.Diff{},
				Runner:      runner.NewLocalRunner(),
				KeepGoing:   keepGoing,
			})
			if err != nil {
				t.Fatalf("StaticGate.Run(keepGoing=%t): %v", keepGoing, err)
			}
			if res.Status != StatusFail {
				t.Fatalf("expected FAIL, got %+v", res)
			}
			_, statErr := os.Stat(marker)
			if !keepGoing {
				if len(res.Commands) != 1 || !os.IsNotExist(statErr) {
					t.Errorf("keepGoing=false: expected fail-fast (cmds=%d, markerErr=%v)", len(res.Commands), statErr)
				}
			} else {
				if len(res.Commands) != 2 || statErr != nil {
					t.Errorf("keepGoing=true: expected all commands to run (cmds=%d, markerErr=%v)", len(res.Commands), statErr)
				}
			}
		}
	})

	t.Run("held_out gate", func(t *testing.T) {
		hostDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(hostDir, "dummy.txt"), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, keepGoing := range []bool{false, true} {
			wtDir := t.TempDir()
			marker := filepath.Join(wtDir, "second_heldout.txt")
			c := &contract.Contract{
				CanonicalHostDir: hostDir,
				Gates: contract.Gates{
					HeldOut: contract.HeldOutGate{
						HostDir:    hostDir,
						MountTo:    ".heldout",
						Disclosure: contract.DisclosureSummary,
						Commands:   makeRules(marker),
					},
				},
			}
			res, err := (&HeldOutGate{}).Run(context.Background(), EvalContext{
				Contract:    c,
				WorktreeDir: wtDir,
				Runner:      runner.NewLocalRunner(),
				KeepGoing:   keepGoing,
			})
			if err != nil {
				t.Fatalf("HeldOutGate.Run(keepGoing=%t): %v", keepGoing, err)
			}
			if res.Status != StatusFail {
				t.Fatalf("expected FAIL, got %+v", res)
			}
			_, statErr := os.Stat(marker)
			if !keepGoing {
				if len(res.Commands) != 1 || !os.IsNotExist(statErr) {
					t.Errorf("keepGoing=false: expected fail-fast (cmds=%d, markerErr=%v)", len(res.Commands), statErr)
				}
			} else {
				if len(res.Commands) != 2 || statErr != nil {
					t.Errorf("keepGoing=true: expected all commands to run (cmds=%d, markerErr=%v)", len(res.Commands), statErr)
				}
			}
		}
	})
}
