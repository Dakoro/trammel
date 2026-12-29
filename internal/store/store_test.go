package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if ver != 4 {
		t.Fatalf("expected schema version 4, got %d", ver)
	}

	var syncMode int
	if err := st.db.QueryRow("PRAGMA synchronous;").Scan(&syncMode); err != nil {
		t.Fatalf("query synchronous: %v", err)
	}
	if syncMode != 2 {
		t.Fatalf("expected PRAGMA synchronous=2 (FULL), got %d", syncMode)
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

func TestMigrateV1ToV2PreservesDataAndAddsTables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-v1.db")

	// Manually construct a genuine v1 database without v2 tables.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	v1Schema := []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);`,
		`CREATE TABLE runs (
			id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, command TEXT NOT NULL,
			contract_name TEXT NOT NULL, contract_sha256 TEXT NOT NULL,
			base_ref TEXT NOT NULL, base_sha TEXT NOT NULL, diff_sha256 TEXT NOT NULL,
			stage TEXT NOT NULL, disclosure TEXT NOT NULL, status TEXT NOT NULL,
			duration_ms INTEGER NOT NULL, files_changed INTEGER NOT NULL,
			lines_added INTEGER NOT NULL, lines_deleted INTEGER NOT NULL, net_loc INTEGER NOT NULL,
			model TEXT NOT NULL DEFAULT '', harness TEXT NOT NULL DEFAULT '',
			task_id TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '',
			metrics_json TEXT NOT NULL DEFAULT '', verdict_json TEXT NOT NULL,
			redacted_verdict_json TEXT NOT NULL
		);`,
		`CREATE TABLE dead_ends (
			id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
			contract_name TEXT NOT NULL, contract_sha256 TEXT NOT NULL,
			base_sha TEXT NOT NULL, diff_sha256 TEXT NOT NULL,
			failed_gate TEXT NOT NULL, rule_id TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL, counterexample TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '', harness TEXT NOT NULL DEFAULT '',
			task_id TEXT NOT NULL DEFAULT '', occurrences INTEGER NOT NULL DEFAULT 1,
			UNIQUE(contract_sha256, base_sha, diff_sha256)
		);`,
		`CREATE TABLE baseline_cache (
			contract_sha256 TEXT NOT NULL, base_sha TEXT NOT NULL,
			status TEXT NOT NULL, duration_ms INTEGER NOT NULL, verified_at TEXT NOT NULL,
			PRIMARY KEY (contract_sha256, base_sha)
		);`,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-12-23T00:00:00Z');`,
		`INSERT INTO runs (
			id, timestamp, command, contract_name, contract_sha256, base_ref, base_sha,
			diff_sha256, stage, disclosure, status, duration_ms, files_changed,
			lines_added, lines_deleted, net_loc, verdict_json, redacted_verdict_json
		) VALUES (
			'legacy-run-1', '2026-12-23T00:00:00Z', 'verify', 'demo', 'csha-v1', 'main', 'bsha-v1',
			'dsha-v1', 'final', 'summary', 'PASS', 10, 1, 2, 1, 1, '{}', '{}'
		);`,
	}
	for _, stmt := range v1Schema {
		if _, err := rawDB.Exec(stmt); err != nil {
			t.Fatalf("exec v1 stmt: %v", err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	// Open with v2 store: should upgrade cleanly while preserving legacy-run-1.
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v1 db: %v", err)
	}
	defer st.Close()

	ver, err := st.SchemaVersion()
	if err != nil || ver != 4 {
		t.Fatalf("expected upgraded schema version 4, got ver=%d err=%v", ver, err)
	}
	rec, found, err := st.GetRun("legacy-run-1")
	if err != nil || !found || rec.ContractSHA256 != "csha-v1" {
		t.Fatalf("expected legacy-run-1 preserved, got found=%t rec=%+v err=%v", found, rec, err)
	}

	// Verify run_diffs and promotions work on the upgraded DB.
	diffBytes := []byte("diff --git a/a.txt b/a.txt\n")
	if err := st.PutRunDiff("dsha-v2", diffBytes); err != nil {
		t.Fatalf("PutRunDiff: %v", err)
	}
	// Idempotent INSERT OR IGNORE must not fail or overwrite.
	if err := st.PutRunDiff("dsha-v2", []byte("different")); err != nil {
		t.Fatalf("PutRunDiff duplicate: %v", err)
	}
	gotDiff, ok, err := st.GetRunDiff("dsha-v2")
	if err != nil || !ok || string(gotDiff) != string(diffBytes) {
		t.Fatalf("GetRunDiff: ok=%t got=%q err=%v", ok, string(gotDiff), err)
	}

	// Empty diff must also be stored as non-null BLOB.
	if err := st.PutRunDiff("dsha-empty", nil); err != nil {
		t.Fatalf("PutRunDiff empty: %v", err)
	}
	gotEmpty, ok, err := st.GetRunDiff("dsha-empty")
	if err != nil || !ok || len(gotEmpty) != 0 {
		t.Fatalf("GetRunDiff empty: ok=%t len=%d err=%v", ok, len(gotEmpty), err)
	}

	promoID, err := st.RecordPromotion(PromotionRecord{
		ContractName:   "demo",
		ContractSHA256: "csha-v1",
		BaseSHA:        "bsha-v1",
		NewSHA:         "nsha-v1",
		DiffSHA256:     "dsha-v2",
		Mode:           "commit",
		RunID:          "legacy-run-1",
		Status:         PromotionStatusPromoted,
	})
	if err != nil || promoID == "" {
		t.Fatalf("RecordPromotion: id=%q err=%v", promoID, err)
	}
	promos, err := st.ListPromotions("csha-v1")
	if err != nil || len(promos) != 1 || promos[0].ID != promoID || promos[0].NewSHA != "nsha-v1" {
		t.Fatalf("ListPromotions: %+v err=%v", promos, err)
	}
}

func TestOpenReadOnlyEnforcesExistenceAndNoWrites(t *testing.T) {
	dir := t.TempDir()
	missingPath := filepath.Join(dir, "does-not-exist.db")

	if _, err := OpenReadOnly(missingPath); err == nil {
		t.Fatalf("expected OpenReadOnly on missing file to fail")
	}
	if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
		t.Fatalf("OpenReadOnly must never create DB file, stat err=%v", err)
	}

	// Create a valid DB, seed data, close it, and make it 0400 read-only on disk.
	dbPath := filepath.Join(dir, "space path", "host.db")
	rw, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open RW: %v", err)
	}
	if err := rw.PutRunDiff("dsha-ro", []byte("patch-data")); err != nil {
		t.Fatal(err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dbPath, 0o600) })

	beforeStat, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)

	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()

	if !ro.ReadOnly() {
		t.Fatalf("expected ReadOnly() == true")
	}
	got, ok, err := ro.GetRunDiff("dsha-ro")
	if err != nil || !ok || string(got) != "patch-data" {
		t.Fatalf("read from RO store failed: ok=%t got=%q err=%v", ok, string(got), err)
	}

	// Every write operation must be rejected.
	if err := ro.PutRunDiff("dsha-write", []byte("x")); err == nil {
		t.Fatalf("expected PutRunDiff to fail on read-only store")
	}
	if _, err := ro.UpsertDeadEnd(DeadEnd{
		ContractName:   "c",
		ContractSHA256: "c1",
		BaseSHA:        "b1",
		DiffSHA256:     "d1",
		FailedGate:     contract.GateScope,
		Summary:        "s",
	}); err == nil {
		t.Fatalf("expected UpsertDeadEnd to fail on read-only store")
	}
	if _, err := ro.RecordPromotion(PromotionRecord{
		ContractName: "c", ContractSHA256: "c1", BaseSHA: "b1", DiffSHA256: "d1", Mode: "commit", Status: PromotionStatusPromoted,
	}); err == nil {
		t.Fatalf("expected RecordPromotion to fail on read-only store")
	}

	afterStat, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if !afterStat.ModTime().Equal(beforeStat.ModTime()) || afterStat.Size() != beforeStat.Size() {
		t.Fatalf("read-only DB file changed: before=(%v,%d) after=(%v,%d)",
			beforeStat.ModTime(), beforeStat.Size(), afterStat.ModTime(), afterStat.Size())
	}
}

func TestMigrationV2ToV3PreservesDataAndAddsNewTables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v2.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}

	v2Schema := []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);`,
		`CREATE TABLE runs (
			id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, command TEXT NOT NULL,
			contract_name TEXT NOT NULL, contract_sha256 TEXT NOT NULL,
			base_ref TEXT NOT NULL, base_sha TEXT NOT NULL, diff_sha256 TEXT NOT NULL,
			stage TEXT NOT NULL, disclosure TEXT NOT NULL, status TEXT NOT NULL,
			duration_ms INTEGER NOT NULL, files_changed INTEGER NOT NULL,
			lines_added INTEGER NOT NULL, lines_deleted INTEGER NOT NULL, net_loc INTEGER NOT NULL,
			model TEXT NOT NULL DEFAULT '', harness TEXT NOT NULL DEFAULT '',
			task_id TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '',
			metrics_json TEXT NOT NULL DEFAULT '', verdict_json TEXT NOT NULL,
			redacted_verdict_json TEXT NOT NULL
		);`,
		`CREATE TABLE dead_ends (
			id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
			contract_name TEXT NOT NULL, contract_sha256 TEXT NOT NULL,
			base_sha TEXT NOT NULL, diff_sha256 TEXT NOT NULL, failed_gate TEXT NOT NULL,
			rule_id TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL,
			counterexample TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',
			harness TEXT NOT NULL DEFAULT '', task_id TEXT NOT NULL DEFAULT '',
			occurrences INTEGER NOT NULL DEFAULT 1,
			UNIQUE(contract_sha256, base_sha, diff_sha256)
		);`,
		`CREATE TABLE baseline_cache (
			contract_sha256 TEXT NOT NULL, base_sha TEXT NOT NULL,
			status TEXT NOT NULL, duration_ms INTEGER NOT NULL, verified_at TEXT NOT NULL,
			PRIMARY KEY (contract_sha256, base_sha)
		);`,
		`CREATE TABLE run_diffs (
			diff_sha256 TEXT PRIMARY KEY, diff_content BLOB NOT NULL, created_at TEXT NOT NULL
		);`,
		`CREATE TABLE promotions (
			id TEXT PRIMARY KEY, promoted_at TEXT NOT NULL, contract_name TEXT NOT NULL,
			contract_sha256 TEXT NOT NULL, base_sha TEXT NOT NULL, new_sha TEXT NOT NULL,
			diff_sha256 TEXT NOT NULL, mode TEXT NOT NULL, run_id TEXT NOT NULL, status TEXT NOT NULL
		);`,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-12-23T00:00:00Z');`,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (2, '2026-12-24T00:00:00Z');`,
		`INSERT INTO promotions (
			id, promoted_at, contract_name, contract_sha256,
			base_sha, new_sha, diff_sha256, mode, run_id, status
		) VALUES (
			'legacy-promo-v2', '2026-12-24T12:00:00Z', 'demo', 'csha-v2',
			'bsha-v2', 'nsha-v2', 'dsha-v2', 'commit', 'run-v2', 'PROMOTED'
		);`,
	}
	for _, stmt := range v2Schema {
		if _, err := rawDB.Exec(stmt); err != nil {
			t.Fatalf("exec v2 stmt: %v", err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open v2 db: %v", err)
	}
	defer st.Close()

	ver, err := st.SchemaVersion()
	if err != nil || ver != 4 {
		t.Fatalf("expected schema version 4, got ver=%d err=%v", ver, err)
	}

	var syncMode int
	if err := st.db.QueryRow("PRAGMA synchronous;").Scan(&syncMode); err != nil {
		t.Fatalf("query synchronous: %v", err)
	}
	if syncMode != 2 {
		t.Fatalf("expected PRAGMA synchronous=2 (FULL), got %d", syncMode)
	}

	// Legacy v2 promotion row must be preserved intact.
	promos, err := st.ListPromotions("csha-v2")
	if err != nil || len(promos) != 1 || promos[0].ID != "legacy-promo-v2" || promos[0].NewSHA != "nsha-v2" {
		t.Fatalf("legacy v2 promotion lost or corrupted: %+v err=%v", promos, err)
	}

	// Write-Ahead Intent lifecycle.
	intentID, err := NewPromotionID()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BeginPromotionIntent(PromotionRecord{
		ID:             intentID,
		ContractName:   "demo",
		ContractSHA256: "csha-v2",
		BaseSHA:        "bsha-v3",
		DiffSHA256:     "dsha-v3",
		Mode:           "commit",
		PID:            4242,
		RepoPath:       "/tmp/repo-a",
	}); err != nil {
		t.Fatalf("BeginPromotionIntent: %v", err)
	}

	inFlight, err := st.ListInFlightPromotions("/tmp/repo-a")
	if err != nil || len(inFlight) != 1 || inFlight[0].ID != intentID || inFlight[0].PID != 4242 {
		t.Fatalf("ListInFlightPromotions(/tmp/repo-a): %+v err=%v", inFlight, err)
	}
	allInFlight, err := st.ListInFlightPromotions("")
	if err != nil || len(allInFlight) != 1 {
		t.Fatalf("ListInFlightPromotions(\"\"): %+v err=%v", allInFlight, err)
	}

	if err := st.ReconcilePromotion(intentID, PromotionStatusCommittedReconciled, "nsha-v3", "2026-12-29T10:00:00Z"); err != nil {
		t.Fatalf("ReconcilePromotion: %v", err)
	}
	inFlightAfter, err := st.ListInFlightPromotions("")
	if err != nil || len(inFlightAfter) != 0 {
		t.Fatalf("expected 0 IN_FLIGHT after reconcile, got %+v err=%v", inFlightAfter, err)
	}

	// held_out_queries + metric_high_water tables.
	if err := st.RecordHeldOutQuery(HeldOutQuery{
		ContractSHA256: "csha-v2",
		BaseSHA:        "bsha-v3",
		TaskID:         "task-1",
		DiffSHA256:     "d1",
		FilesJSON:      `["a.go"]`,
		NetLOC:         2,
		VerdictStatus:  "FAIL",
		Disclosure:     "summary",
	}); err != nil {
		t.Fatalf("RecordHeldOutQuery: %v", err)
	}
	if err := st.RecordHeldOutQuery(HeldOutQuery{
		ContractSHA256: "csha-v2",
		BaseSHA:        "bsha-v3",
		TaskID:         "task-1",
		DiffSHA256:     "d1",
		FilesJSON:      `["a.go"]`,
		NetLOC:         2,
		VerdictStatus:  "FAIL",
		Disclosure:     "summary",
	}); err != nil {
		t.Fatalf("RecordHeldOutQuery duplicate diff: %v", err)
	}
	cnt, err := st.CountDistinctHeldOutQueries("csha-v2", "bsha-v3", "task-1")
	if err != nil || cnt != 1 {
		t.Fatalf("expected 1 distinct query, got %d err=%v", cnt, err)
	}
	seen, err := st.HasHeldOutQueryDiff("csha-v2", "bsha-v3", "task-1", "d1")
	if err != nil || !seen {
		t.Fatalf("expected d1 seen, got %t err=%v", seen, err)
	}

	if err := st.UpsertMetricHighWater("csha-v2", "bsha-v3", "task-1", "throughput", 123.5, ""); err != nil {
		t.Fatalf("UpsertMetricHighWater: %v", err)
	}
	hw, err := st.GetMetricHighWaters("csha-v2", "bsha-v3", "task-1")
	if err != nil || hw["throughput"] != 123.5 {
		t.Fatalf("GetMetricHighWaters: %+v err=%v", hw, err)
	}
}
