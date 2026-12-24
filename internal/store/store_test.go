package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
)

func TestOpenWALMigrationsAndPermissions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nested", "host", "trammel.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	ver, err := st.SchemaVersion()
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if ver != 1 {
		t.Fatalf("expected schema version 1, got %d", ver)
	}

	var mode string
	if err := st.db.QueryRow("PRAGMA journal_mode;").Scan(&mode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected WAL journal mode, got %q", mode)
	}

	var fk int
	if err := st.db.QueryRow("PRAGMA foreign_keys;").Scan(&fk); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected db mode 0600, got %o", info.Mode().Perm())
	}
}

func TestRecordRunDeadEndUpsertFiltersAndBaselineCache(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "trammel.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Record a run with provenance and metrics_json.
	fullV := report.Verdict{
		SchemaVersion:  1,
		Status:         report.VerdictFail,
		Stage:          "final",
		ContractName:   "demo",
		ContractSHA256: "csha111",
		BaseRef:        "main",
		BaseSHA:        "bsha111",
		DiffSHA256:     "dsha111",
		DurationMS:     123,
		Disclosure:     contract.DisclosureSummary,
		DiffStats: report.DiffStats{
			FilesChanged: 2,
			LinesAdded:   10,
			LinesDeleted: 4,
			NetLOC:       6,
		},
		Metrics: []gates.MetricResult{
			{ID: "p99", Baseline: 100, Candidate: 105, Delta: -5, Direction: contract.DirectionLowerIsBetter, Status: gates.StatusFail},
		},
		Gates: []gates.Result{
			{
				Name:    contract.GateScope,
				Status:  gates.StatusFail,
				Summary: "1 scope violation(s)",
				Findings: []gates.Finding{
					{RuleID: "scope.deny_write", Path: "go.mod", Message: "path \"go.mod\" matches scope.deny_write"},
				},
			},
		},
		Timestamp: "2026-12-24T10:00:00Z",
	}
	pubV := report.ApplyDisclosure(fullV, contract.DisclosureSummary)

	runID, err := st.RecordVerifyRun(fullV, pubV, Provenance{
		Model:   "claude-sonnet",
		Harness: "pi",
		TaskID:  "task-42",
		Label:   "attempt-1",
	})
	if err != nil {
		t.Fatalf("RecordVerifyRun #1: %v", err)
	}

	gotRun, found, err := st.GetRun(runID)
	if err != nil || !found {
		t.Fatalf("GetRun(%q): found=%t err=%v", runID, found, err)
	}
	if gotRun.Model != "claude-sonnet" || gotRun.Harness != "pi" || gotRun.TaskID != "task-42" || gotRun.Label != "attempt-1" {
		t.Fatalf("unexpected provenance: %+v", gotRun)
	}
	if !strings.Contains(gotRun.MetricsJSON, `"id":"p99"`) {
		t.Fatalf("expected metrics_json to contain p99, got %q", gotRun.MetricsJSON)
	}

	// Second failure with same (contract_sha, base_sha, diff_sha) increments occurrences.
	fullV.Timestamp = "2026-12-24T10:05:00Z"
	pubV = report.ApplyDisclosure(fullV, contract.DisclosureSummary)
	if _, err := st.RecordVerifyRun(fullV, pubV, Provenance{Model: "claude-sonnet", Harness: "pi", TaskID: "task-42"}); err != nil {
		t.Fatalf("RecordVerifyRun #2: %v", err)
	}

	de, found, err := st.FindDeadEnd("csha111", "bsha111", "dsha111")
	if err != nil || !found {
		t.Fatalf("FindDeadEnd: found=%t err=%v", found, err)
	}
	if de.Occurrences != 2 {
		t.Fatalf("expected occurrences=2, got %d", de.Occurrences)
	}
	if de.FailedGate != contract.GateScope || de.RuleID != "scope.deny_write" {
		t.Fatalf("unexpected dead-end: %+v", de)
	}

	// Insert a second dead-end with newer timestamp and different provenance for filter/order checks.
	id2, err := st.UpsertDeadEnd(DeadEnd{
		CreatedAt:      "2026-12-24T11:00:00Z",
		ContractName:   "other",
		ContractSHA256: "csha222",
		BaseSHA:        "bsha222",
		DiffSHA256:     "dsha222",
		FailedGate:     contract.GateFrozen,
		RuleID:         "go-test",
		Summary:        "1/1 frozen command(s) failed",
		Model:          "gemini-pro",
		Harness:        "agy",
		TaskID:         "task-99",
	})
	if err != nil {
		t.Fatalf("UpsertDeadEnd #2: %v", err)
	}

	all, err := st.ListDeadEnds(DeadEndFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListDeadEnds: %v", err)
	}
	if len(all) != 2 || all[0].ID != id2 || all[1].ID != de.ID {
		t.Fatalf("expected descending date order [%d, %d], got %+v", id2, de.ID, all)
	}

	filtered, err := st.ListDeadEnds(DeadEndFilter{Model: "gemini-pro", Gate: contract.GateFrozen, TaskID: "task-99"})
	if err != nil {
		t.Fatalf("ListDeadEnds filtered: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ID != id2 {
		t.Fatalf("unexpected filtered dead-ends: %+v", filtered)
	}

	// Baseline cache put/get/upsert.
	if _, _, ok, err := st.GetBaseline("csha111", "bsha111"); err != nil || ok {
		t.Fatalf("expected baseline cache miss, got ok=%t err=%v", ok, err)
	}
	if err := st.PutBaseline("csha111", "bsha111", "PASS", 450); err != nil {
		t.Fatalf("PutBaseline: %v", err)
	}
	status, dur, ok, err := st.GetBaseline("csha111", "bsha111")
	if err != nil || !ok || status != "PASS" || dur != 450 {
		t.Fatalf("GetBaseline: status=%q dur=%d ok=%t err=%v", status, dur, ok, err)
	}
}

func TestDeadEndNeverLeaksHeldOut(t *testing.T) {
	const secretOut = "SECRET_HELD_OUT_STDOUT_TOKEN_XYZ"
	const secretErr = "SECRET_HELD_OUT_STDERR_TOKEN_ABC"
	const secretCmd = "--secret-flag-98765"

	rawVerdict := report.Verdict{
		SchemaVersion:  1,
		Status:         report.VerdictFail,
		Stage:          "final",
		ContractName:   "secret-contract",
		ContractSHA256: "csha-sec",
		BaseRef:        "main",
		BaseSHA:        "bsha-sec",
		DiffSHA256:     "dsha-sec",
		Disclosure:     contract.DisclosureFull,
		Gates: []gates.Result{
			{
				Name:    contract.GateHeldOut,
				Status:  gates.StatusFail,
				Summary: "1/1 held-out command(s) failed",
				Findings: []gates.Finding{
					{RuleID: "secret-suite-id", Message: "failed with " + secretErr},
				},
				Commands: []gates.CommandOutcome{
					{
						ID:       "secret-suite-id",
						Cmd:      []string{"go", "test", secretCmd},
						Status:   gates.StatusFail,
						ExitCode: 1,
						Stdout:   secretOut,
						Stderr:   secretErr,
					},
				},
			},
		},
		Timestamp: "2026-12-24T12:00:00Z",
	}

	for _, disc := range []string{contract.DisclosureOpaque, contract.DisclosureSummary} {
		pub := report.ApplyDisclosure(rawVerdict, disc)
		de, ok := BuildDeadEndFromVerdict(pub, Provenance{Model: "m1"})
		if !ok {
			t.Fatalf("disclosure=%s: expected dead-end to be built", disc)
		}
		if de.FailedGate != contract.GateHeldOut {
			t.Fatalf("disclosure=%s: expected failed_gate=held_out, got %q", disc, de.FailedGate)
		}
		if de.Counterexample != "" {
			t.Errorf("disclosure=%s: expected empty counterexample for held_out, got %q", disc, de.Counterexample)
		}
		combined := de.RuleID + " " + de.Summary + " " + de.Counterexample
		for _, secret := range []string{secretOut, secretErr, secretCmd} {
			if strings.Contains(combined, secret) {
				t.Errorf("disclosure=%s: dead-end leaked %q in %q", disc, secret, combined)
			}
		}
		if disc == contract.DisclosureOpaque && de.RuleID != "" {
			t.Errorf("disclosure=opaque: expected empty rule_id, got %q", de.RuleID)
		}
		if disc == contract.DisclosureSummary && de.RuleID != "secret-suite-id" {
			t.Errorf("disclosure=summary: expected rule_id=secret-suite-id, got %q", de.RuleID)
		}
	}
}
