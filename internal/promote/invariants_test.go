package promote_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
	_ "modernc.org/sqlite"
)

// assertControlPlaneInvariants verifies all Git + SQLite control-plane invariants
// after any promote concurrency, cancellation, or fault-injection scenario.
func assertControlPlaneInvariants(t *testing.T, repoDir, dbPath, expectedBaseSHA, expectedNewSHA string) {
	t.Helper()
	if err := checkControlPlaneInvariants(repoDir, dbPath, expectedBaseSHA, expectedNewSHA); err != nil {
		t.Fatalf("control-plane invariant violation:\n%v", err)
	}
}

func checkControlPlaneInvariants(repoDir, dbPath, expectedBaseSHA, expectedNewSHA string) error {
	ctx := context.Background()
	var violations []string

	canonRepo, err := contract.CanonicalPath(repoDir)
	if err != nil {
		return fmt.Errorf("canonicalize repoDir %q: %w", repoDir, err)
	}

	// 1. Zero residual worktrees: `git worktree list --porcelain` must contain only the main repo.
	wtCmd := exec.CommandContext(ctx, "git", "-C", repoDir, "worktree", "list", "--porcelain")
	wtCmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	wtOut, err := wtCmd.CombinedOutput()
	if err != nil {
		violations = append(violations, fmt.Sprintf("worktree list failed: %v (%s)", err, strings.TrimSpace(string(wtOut))))
	} else {
		var worktrees []string
		for _, line := range strings.Split(string(wtOut), "\n") {
			if strings.HasPrefix(line, "worktree ") {
				worktrees = append(worktrees, strings.TrimSpace(strings.TrimPrefix(line, "worktree ")))
			}
		}
		if len(worktrees) != 1 {
			violations = append(violations, fmt.Sprintf("residual git worktrees detected (%d): %v", len(worktrees), worktrees))
		} else {
			canonWT, cerr := contract.CanonicalPath(worktrees[0])
			if cerr != nil || canonWT != canonRepo {
				violations = append(violations, fmt.Sprintf("unexpected sole worktree %q (expected %q)", worktrees[0], canonRepo))
			}
		}
	}

	// 2. Clean git repository with no transient merge/rebase/cherry-pick state.
	if err := gitwt.CheckRepoClean(ctx, repoDir); err != nil {
		violations = append(violations, fmt.Sprintf("repo not clean: %v", err))
	}

	// Resolve current HEAD.
	headSHA, err := gitwt.ResolveRef(ctx, repoDir, "HEAD")
	if err != nil {
		violations = append(violations, fmt.Sprintf("resolve HEAD failed: %v", err))
	}

	// 3 & 4. SQLite integrity + strict HEAD <-> promotions consistency.
	if dbPath != "" {
		absDB, err := filepath.Abs(dbPath)
		if err != nil {
			violations = append(violations, fmt.Sprintf("abs dbPath: %v", err))
		} else if _, statErr := os.Stat(absDB); statErr == nil {
			dsn := (&url.URL{Scheme: "file", Path: absDB, RawQuery: "mode=ro"}).String()
			db, err := sql.Open("sqlite", dsn)
			if err != nil {
				violations = append(violations, fmt.Sprintf("open sqlite ro: %v", err))
			} else {
				defer db.Close()
				_, _ = db.Exec("PRAGMA busy_timeout = 5000;")
				_, _ = db.Exec("PRAGMA query_only = ON;")

				// 4a. PRAGMA integrity_check == ok
				rows, err := db.Query("PRAGMA integrity_check;")
				if err != nil {
					violations = append(violations, fmt.Sprintf("PRAGMA integrity_check query failed: %v", err))
				} else {
					var results []string
					for rows.Next() {
						var s string
						if err := rows.Scan(&s); err == nil {
							results = append(results, s)
						}
					}
					_ = rows.Close()
					if len(results) != 1 || results[0] != "ok" {
						violations = append(violations, fmt.Sprintf("PRAGMA integrity_check failed: %v", results))
					}
				}

				// 4b. Every promotion with non-empty run_id must reference an existing run in `runs`.
				var danglingRuns int
				if err := db.QueryRow(`
SELECT COUNT(*) FROM promotions p
WHERE p.run_id != '' AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.id = p.run_id)`).Scan(&danglingRuns); err != nil {
					violations = append(violations, fmt.Sprintf("check promotions.run_id FK failed: %v", err))
				} else if danglingRuns > 0 {
					violations = append(violations, fmt.Sprintf("found %d promotion(s) referencing non-existent run_id", danglingRuns))
				}

				// 4c. No PASS run may appear in dead_ends for the same (contract_sha256, base_sha, diff_sha256).
				var passInDeadEnds int
				if err := db.QueryRow(`
SELECT COUNT(*) FROM runs r
JOIN dead_ends d
  ON r.contract_sha256 = d.contract_sha256
 AND r.base_sha = d.base_sha
 AND r.diff_sha256 = d.diff_sha256
WHERE r.status = 'PASS'`).Scan(&passInDeadEnds); err != nil {
					violations = append(violations, fmt.Sprintf("check PASS vs dead_ends failed: %v", err))
				} else if passInDeadEnds > 0 {
					violations = append(violations, fmt.Sprintf("found %d PASS run(s) also present in dead_ends for same (contract_sha256, base_sha, diff_sha256)", passInDeadEnds))
				}

				// 4d. Zero lingering IN_FLIGHT promotions remain after completion/reconciliation.
				var inFlightCount int
				if err := db.QueryRow(
					"SELECT COUNT(*) FROM promotions WHERE status = ?",
					store.PromotionStatusInFlight,
				).Scan(&inFlightCount); err != nil {
					violations = append(violations, fmt.Sprintf("check IN_FLIGHT promotions failed: %v", err))
				} else if inFlightCount > 0 {
					violations = append(violations, fmt.Sprintf("found %d unresolved IN_FLIGHT promotion(s)", inFlightCount))
				}

				// 3. Strict HEAD <-> promotions coherence.
				if headSHA != "" {
					switch {
					case headSHA == expectedBaseSHA:
						var promotedFromBase int
						if err := db.QueryRow(
							"SELECT COUNT(*) FROM promotions WHERE status IN (?, ?) AND base_sha = ?",
							store.PromotionStatusPromoted, store.PromotionStatusCommittedReconciled, expectedBaseSHA,
						).Scan(&promotedFromBase); err != nil {
							violations = append(violations, fmt.Sprintf("query promotions for base_sha: %v", err))
						} else if promotedFromBase > 0 {
							violations = append(violations, fmt.Sprintf("HEAD is at base_sha %s but found %d PROMOTED row(s) (or COMMITTED_RECONCILED) from base_sha", expectedBaseSHA, promotedFromBase))
						}
						if expectedNewSHA != "" && expectedNewSHA != expectedBaseSHA {
							var promotedToNew int
							if err := db.QueryRow(
								"SELECT COUNT(*) FROM promotions WHERE status IN (?, ?) AND new_sha = ?",
								store.PromotionStatusPromoted, store.PromotionStatusCommittedReconciled, expectedNewSHA,
							).Scan(&promotedToNew); err != nil {
								violations = append(violations, fmt.Sprintf("query promotions for new_sha: %v", err))
							} else if promotedToNew > 0 {
								violations = append(violations, fmt.Sprintf("HEAD is at base_sha %s but found %d PROMOTED row(s) (or COMMITTED_RECONCILED) targeting new_sha %s", expectedBaseSHA, promotedToNew, expectedNewSHA))
							}
						}

					case expectedNewSHA != "" && headSHA == expectedNewSHA:
						var matching int
						var contractSHA, diffSHA, runID string
						rows, err := db.Query(`
SELECT contract_sha256, diff_sha256, run_id FROM promotions
WHERE status IN (?, ?) AND base_sha = ? AND new_sha = ?`,
							store.PromotionStatusPromoted, store.PromotionStatusCommittedReconciled, expectedBaseSHA, expectedNewSHA,
						)
						if err != nil {
							violations = append(violations, fmt.Sprintf("query matching promotions: %v", err))
						} else {
							for rows.Next() {
								matching++
								_ = rows.Scan(&contractSHA, &diffSHA, &runID)
							}
							_ = rows.Close()
						}
						if matching != 1 {
							violations = append(violations, fmt.Sprintf("HEAD is at new_sha %s but expected exactly 1 PROMOTED row (%s -> %s), found %d",
								expectedNewSHA, expectedBaseSHA, expectedNewSHA, matching))
						} else {
							if contractSHA == "" || diffSHA == "" {
								violations = append(violations, fmt.Sprintf("PROMOTED row for %s -> %s has empty contract_sha256 or diff_sha256", expectedBaseSHA, expectedNewSHA))
							}
							if runID != "" {
								var rContract, rBase, rDiff, rStatus string
								if err := db.QueryRow(
									"SELECT contract_sha256, base_sha, diff_sha256, status FROM runs WHERE id = ?", runID,
								).Scan(&rContract, &rBase, &rDiff, &rStatus); err != nil {
									violations = append(violations, fmt.Sprintf("load run %q for PROMOTED row: %v", runID, err))
								} else if rContract != contractSHA || rBase != expectedBaseSHA || rDiff != diffSHA || rStatus != report.VerdictPass {
									violations = append(violations, fmt.Sprintf("PROMOTED row run %q mismatch: run=(%s,%s,%s,%s) promo=(%s,%s,%s)",
										runID, rContract, rBase, rDiff, rStatus, contractSHA, expectedBaseSHA, diffSHA))
								}
							}
						}

					default:
						violations = append(violations, fmt.Sprintf("HEAD %s matches neither expectedBaseSHA %s nor expectedNewSHA %s",
							headSHA, expectedBaseSHA, expectedNewSHA))
					}
				}
			}
		}
	} else if headSHA != "" && headSHA != expectedBaseSHA && (expectedNewSHA == "" || headSHA != expectedNewSHA) {
		violations = append(violations, fmt.Sprintf("HEAD %s matches neither expectedBaseSHA %s nor expectedNewSHA %s",
			headSHA, expectedBaseSHA, expectedNewSHA))
	}

	if len(violations) > 0 {
		return fmt.Errorf("%s", strings.Join(violations, "\n"))
	}
	return nil
}

// TestControlPlaneOracleCatchesInjectedViolations is a canary test proving that
// the invariants oracle actually fails when real violations are injected.
func TestControlPlaneOracleCatchesInjectedViolations(t *testing.T) {
	ctx := context.Background()

	t.Run("catches orphan git worktree", func(t *testing.T) {
		f := setupPromoFixture(t)
		st, err := store.Open(f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		// Baseline must pass first.
		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, "")

		// Inject an orphan worktree.
		wt, err := gitwt.CreateWorktree(ctx, f.repoDir, f.baseSHA)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = wt.Close() }()

		err = checkControlPlaneInvariants(f.repoDir, f.dbPath, f.baseSHA, "")
		if err == nil || !strings.Contains(err.Error(), "residual git worktrees") {
			t.Fatalf("expected oracle to detect residual worktree, got err=%v", err)
		}
	})

	t.Run("catches HEAD vs promotions desynchronization", func(t *testing.T) {
		f := setupPromoFixture(t)

		// Perform a valid promotion first.
		res, code := promote.Execute(ctx, promote.Options{
			ContractPath: f.contractPath,
			DiffPath:     f.validDiff,
			DBPath:       f.dbPath,
			Mode:         promote.ModeCommit,
			Verify:       realVerify,
		})
		if code != promote.ExitPass || res.NewSHA == "" {
			t.Fatalf("setup promote failed: code=%d res=%+v", code, res)
		}
		assertControlPlaneInvariants(t, f.repoDir, f.dbPath, f.baseSHA, res.NewSHA)

		// Case A: Roll HEAD back to baseSHA while keeping PROMOTED row in DB -> desync!
		if err := gitwt.ResetHard(ctx, f.repoDir, f.baseSHA); err != nil {
			t.Fatal(err)
		}
		err := checkControlPlaneInvariants(f.repoDir, f.dbPath, f.baseSHA, res.NewSHA)
		if err == nil || !strings.Contains(err.Error(), "PROMOTED row") {
			t.Fatalf("expected oracle to detect HEAD==baseSHA with PROMOTED row, got err=%v", err)
		}

		// Case B: Advance HEAD back to newSHA and delete promotions rows -> desync!
		if err := gitwt.ResetHard(ctx, f.repoDir, res.NewSHA); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("DELETE FROM promotions"); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		_ = db.Close()

		err = checkControlPlaneInvariants(f.repoDir, f.dbPath, f.baseSHA, res.NewSHA)
		if err == nil || !strings.Contains(err.Error(), "expected exactly 1 PROMOTED row") {
			t.Fatalf("expected oracle to detect HEAD==newSHA without PROMOTED row, got err=%v", err)
		}
	})

	t.Run("catches dirty repo and PASS run in dead_ends", func(t *testing.T) {
		f := setupPromoFixture(t)
		st, err := store.Open(f.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		v := report.Verdict{
			SchemaVersion:  1,
			Status:         report.VerdictPass,
			Stage:          "final",
			ContractName:   "promo-demo",
			ContractSHA256: f.contractSHA,
			BaseRef:        "main",
			BaseSHA:        f.baseSHA,
			DiffSHA256:     "deadbeef",
			Disclosure:     contract.DisclosureSummary,
			Timestamp:      "2026-12-24T10:00:00Z",
		}
		if _, err := st.RecordVerifyRun(v, v, store.Provenance{}); err != nil {
			t.Fatal(err)
		}
		// Inject contradictory dead_end for the same PASS tuple.
		if _, err := st.UpsertDeadEnd(store.DeadEnd{
			ContractName:   "promo-demo",
			ContractSHA256: f.contractSHA,
			BaseSHA:        f.baseSHA,
			DiffSHA256:     "deadbeef",
			FailedGate:     contract.GateStatic,
			Summary:        "corrupted",
		}); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		err = checkControlPlaneInvariants(f.repoDir, f.dbPath, f.baseSHA, "")
		if err == nil || !strings.Contains(err.Error(), "PASS run(s) also present in dead_ends") {
			t.Fatalf("expected oracle to detect PASS run in dead_ends, got err=%v", err)
		}

		// Also inject dirty file in repo.
		if err := os.WriteFile(filepath.Join(f.repoDir, "stray.txt"), []byte("dirty"), 0o644); err != nil {
			t.Fatal(err)
		}
		err = checkControlPlaneInvariants(f.repoDir, f.dbPath, f.baseSHA, "")
		if err == nil || !strings.Contains(err.Error(), "repo not clean") {
			t.Fatalf("expected oracle to detect dirty repo, got err=%v", err)
		}
	})
}
