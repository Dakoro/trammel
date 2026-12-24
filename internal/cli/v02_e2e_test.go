package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/canary"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/report"
	_ "modernc.org/sqlite"
)

func TestHostRepoSeparationRejectsDBInsideRepoDirectAndSymlink(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()
	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "db-separation"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["**"]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	directDB := filepath.Join(repo, "inside.db")

	dirLink := filepath.Join(hostDir, "link_to_repo")
	if err := os.Symlink(repo, dirLink); err != nil {
		t.Fatal(err)
	}
	viaDirLinkDB := filepath.Join(dirLink, "sneaky.db")

	danglingDB := filepath.Join(hostDir, "dangling_into_repo.db")
	if err := os.Symlink(filepath.Join(repo, "dangling_target.db"), danglingDB); err != nil {
		t.Fatal(err)
	}

	badDBPaths := []struct {
		name string
		path string
	}{
		{"direct inside repo", directDB},
		{"via directory symlink", viaDirLinkDB},
		{"via dangling file symlink", danglingDB},
	}

	for _, tc := range badDBPaths {
		t.Run("verify_"+tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), []string{
				"verify", "--contract", contractPath, "--diff", "-", "--db", tc.path, "--format", "json",
			}, strings.NewReader(""), &stdout, &stderr)
			if code != ExitError {
				t.Fatalf("expected ExitError(2), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("expected silent stderr in JSON mode, got %q", stderr.String())
			}
			var errObj map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &errObj); err != nil || errObj["status"] != "ERROR" {
				t.Fatalf("expected JSON ERROR on stdout, got %q (err=%v)", stdout.String(), err)
			}
		})

		t.Run("canary_"+tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), []string{
				"canary", "--contract", contractPath, "--db", tc.path, "--format", "json",
			}, nil, &stdout, &stderr)
			if code != ExitError {
				t.Fatalf("expected ExitError(2), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("expected silent stderr in JSON mode, got %q", stderr.String())
			}
		})

		t.Run("dead-ends_check_"+tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), []string{
				"dead-ends", "check", "--db", tc.path, "--contract", contractPath, "--diff", "-", "--format", "json",
			}, strings.NewReader(""), &stdout, &stderr)
			if code != ExitError {
				t.Fatalf("expected ExitError(2), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("expected silent stderr in JSON mode, got %q", stderr.String())
			}
		})
	}

	// Ensure none of the rejected DB files were created inside repo.
	for _, p := range []string{directDB, filepath.Join(repo, "sneaky.db"), filepath.Join(repo, "dangling_target.db")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("rejected db path %q must not be created inside repo", p)
		}
	}
}

func TestDeadEndsWorkflowAndHeldOutNonLeakageE2E(t *testing.T) {
	const secretOut = "HELD_OUT_SECRET_MARKER_V02_OUT_9911"
	const secretErr = "HELD_OUT_SECRET_MARKER_V02_ERR_8822"
	const secretArg = "--super-secret-heldout-arg-7733"

	repo := initMiniRepo(t)
	hostDir := t.TempDir()
	heldOutDir := filepath.Join(hostDir, "vault")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(heldOutDir, "check.sh"),
		[]byte("#!/bin/sh\necho '"+secretOut+"'\necho '"+secretErr+"' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "dead-ends-e2e"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["**"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = "eval_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "heldout-secret-rule"
cmd = ["sh", "eval_mount/check.sh", "`+secretArg+`"]
timeout = "10s"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(hostDir, "store", "trammel.db")
	failingDiff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1,2 @@
 ok
+attempt-a
`
	otherDiff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1,2 @@
 ok
+attempt-b-unknown
`

	// 1. Run verify twice under summary disclosure -> FAIL, upserts dead_end with occurrences=2.
	for attempt := 1; attempt <= 2; attempt++ {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify",
			"--contract", contractPath,
			"--diff", "-",
			"--db", dbPath,
			"--disclosure", "summary",
			"--model", "claude-opus",
			"--harness", "pi-agent",
			"--task-id", "TASK-101",
			"--label", "try",
			"--format", "json",
		}, strings.NewReader(failingDiff), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("verify attempt %d expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", attempt, code, stdout.String(), stderr.String())
		}
		// Verify runs table retains full private verdict_json while redacted_verdict_json hides secrets.
		sqlDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		var fullVJSON, redactedVJSON string
		if err := sqlDB.QueryRow("SELECT verdict_json, redacted_verdict_json FROM runs ORDER BY rowid DESC LIMIT 1").Scan(&fullVJSON, &redactedVJSON); err != nil {
			sqlDB.Close()
			t.Fatalf("query runs verdict_json: %v", err)
		}
		sqlDB.Close()
		if !strings.Contains(fullVJSON, secretOut) {
			t.Errorf("runs.verdict_json should retain full private host output")
		}
		if strings.Contains(redactedVJSON, secretOut) || strings.Contains(redactedVJSON, secretArg) {
			t.Errorf("runs.redacted_verdict_json leaked secret output/cmd")
		}
	}

	// 2. dead-ends check on known failingDiff -> exit 1 (instant, no worktree).
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"dead-ends", "check",
			"--db", dbPath,
			"--contract", contractPath,
			"--diff", "-",
			"--format", "json",
		}, strings.NewReader(failingDiff), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("dead-ends check on known diff expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("expected silent stderr in JSON mode, got %q", stderr.String())
		}
		var chk deadEndCheckJSON
		if err := json.Unmarshal(stdout.Bytes(), &chk); err != nil {
			t.Fatalf("unmarshal check json: %v\n%s", err, stdout.String())
		}
		if !chk.Matched || chk.DeadEnd == nil || chk.DeadEnd.FailedGate != contract.GateHeldOut ||
			chk.DeadEnd.RuleID != "heldout-secret-rule" || chk.DeadEnd.Occurrences != 2 ||
			chk.DeadEnd.Model != "claude-opus" || chk.DeadEnd.Harness != "pi-agent" || chk.DeadEnd.TaskID != "TASK-101" {
			t.Fatalf("unexpected dead-end check payload: %+v", chk)
		}
		for _, secret := range []string{secretOut, secretErr, secretArg} {
			if strings.Contains(stdout.String(), secret) {
				t.Fatalf("dead-ends check leaked %q:\n%s", secret, stdout.String())
			}
		}
	}

	// 3. dead-ends check on unknown diff -> exit 0.
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"dead-ends", "check",
			"--db", dbPath,
			"--contract", contractPath,
			"--diff", "-",
			"--format", "json",
		}, strings.NewReader(otherDiff), &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("dead-ends check on unknown diff expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
	}

	// 4. dead-ends list, show, export (json & markdown) MUST NEVER leak held_out secrets.
	checks := [][]string{
		{"dead-ends", "--db", dbPath, "list", "--model", "claude-opus", "--gate", "held_out", "--task-id", "TASK-101"},
		{"dead-ends", "list", "--db", dbPath, "--format", "json"},
		{"dead-ends", "show", "1", "--db", dbPath},
		{"dead-ends", "show", "1", "--db", dbPath, "--format", "json"},
		{"dead-ends", "export", "--db", dbPath, "--task-id", "TASK-101", "--format", "markdown"},
		{"dead-ends", "export", "--db", dbPath, "--task-id", "TASK-101", "--format", "json"},
	}
	for _, cmdArgs := range checks {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), cmdArgs, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("cmd %v expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", cmdArgs, code, stdout.String(), stderr.String())
		}
		combined := stdout.String() + stderr.String()
		for _, secret := range []string{secretOut, secretErr, secretArg} {
			if strings.Contains(combined, secret) {
				t.Fatalf("cmd %v leaked %q:\n%s", cmdArgs, secret, combined)
			}
		}
	}

	// 5. Verify opaque disclosure hides rule_id as well in dead-ends.
	opaqueDiff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1,2 @@
 ok
+attempt-opaque
`
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", contractPath, "--diff", "-",
			"--db", dbPath, "--disclosure", "opaque", "--task-id", "TASK-OPAQUE",
		}, strings.NewReader(opaqueDiff), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("opaque verify expected ExitFail(1), got %d", code)
		}

		stdout.Reset()
		stderr.Reset()
		code = Run(context.Background(), []string{
			"dead-ends", "export", "--db", dbPath, "--task-id", "TASK-OPAQUE", "--format", "markdown",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("opaque export expected ExitPass(0), got %d\nstderr=%s", code, stderr.String())
		}
		for _, forbidden := range []string{secretOut, secretErr, secretArg, "heldout-secret-rule"} {
			if strings.Contains(stdout.String(), forbidden) {
				t.Fatalf("opaque dead-ends export leaked %q:\n%s", forbidden, stdout.String())
			}
		}
	}

	// 6. Verify dead-ends JSON guaranteed on exit_code = 2.
	errCases := [][]string{
		{"dead-ends", "--format", "json"},
		{"dead-ends", "bogus", "--format", "json"},
		{"dead-ends", "list", "--format", "json"},
		{"dead-ends", "show", "999", "--db", dbPath, "--format", "json"},
		{"dead-ends", "show", "notanint", "--db", dbPath, "--format", "json"},
		{"dead-ends", "check", "--db", dbPath, "--format", "json"},
		{"dead-ends", "export", "--format", "json"},
	}
	for _, args := range errCases {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), args, strings.NewReader(""), &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("args %v expected ExitError(2), got %d\nstdout=%s\nstderr=%s", args, code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("args %v expected silent stderr in JSON mode, got %q", args, stderr.String())
		}
		var errObj map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &errObj); err != nil || errObj["status"] != "ERROR" {
			t.Fatalf("args %v expected JSON ERROR, got %q (err=%v)", args, stdout.String(), err)
		}
	}
}

func TestCanaryBaselineCacheCLIE2E(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()
	counterFile := filepath.Join(hostDir, "baseline_runs.log")
	dbPath := filepath.Join(hostDir, "cache.db")

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "canary-cache-e2e"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["allowed.txt"]
deny_write = ["app.txt"]

[[gates.frozen]]
id = "count-run"
cmd = ["sh", "-c", "echo ran >> '`+filepath.ToSlash(counterFile)+`'"]
timeout = "10s"

[[canaries]]
name = "deny-app"
expect_gate_fail = "scope"
expect_rule_id = "scope.deny_write"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "bad\n"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	countLines := func() int {
		data, err := os.ReadFile(counterFile)
		if err != nil {
			return 0
		}
		trimmed := strings.TrimSpace(string(data))
		if trimmed == "" {
			return 0
		}
		return len(strings.Split(trimmed, "\n"))
	}

	// Run 1: cold cache -> executes baseline (1 line) + canary stops at scope (0 frozen runs).
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath, "--db", dbPath, "--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("run 1 expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var rep canary.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.BaselineStatus != report.VerdictPass || rep.BaselineCached {
			t.Fatalf("run 1 unexpected baseline status: %+v", rep)
		}
		if got := countLines(); got != 1 {
			t.Fatalf("run 1 expected 1 baseline frozen run, got %d", got)
		}
	}

	// Run 2: warm cache -> baseline is PASS (cached), frozen command NOT re-executed (still 1 line).
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath, "--db", dbPath, "--no-progress",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("run 2 expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "Baseline:       PASS (cached)") {
			t.Fatalf("run 2 expected 'Baseline:       PASS (cached)' in human output, got:\n%s", stdout.String())
		}
		if got := countLines(); got != 1 {
			t.Fatalf("run 2 should not have re-executed baseline, got %d runs", got)
		}
	}

	// Run 3: --no-baseline-cache -> bypasses cache and re-executes baseline (now 2 lines).
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"canary", "--contract", contractPath, "--db", dbPath, "--no-baseline-cache", "--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("run 3 expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var rep canary.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.BaselineStatus != report.VerdictPass || rep.BaselineCached {
			t.Fatalf("run 3 expected fresh PASS, got %+v", rep)
		}
		if got := countLines(); got != 2 {
			t.Fatalf("run 3 expected 2 baseline runs after --no-baseline-cache, got %d", got)
		}
	}
}

func TestPlaceholdersAndMetricsGateE2E(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()
	dbPath := filepath.Join(hostDir, "metrics.db")

	// Write a tiny script inside repo? Wait: repo is clean; let's create a metric file committed in repo
	// by reading app.txt line count or numeric value in app.txt!
	// Even better: compute metric from app.txt content so baseline (app.txt = "ok\n", len=3)
	// vs candidate diff changes metric deterministically!
	contractPath := filepath.Join(hostDir, "trammel.toml")
	contractBody := `
schema_version = 1
name = "metrics-e2e"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[env.set]
TRAMMEL_TEST_REPO = "${REPO}"
TRAMMEL_TEST_WT = "${WORKTREE}"

[[gates.frozen]]
id = "check-placeholders"
cmd = ["sh", "-c", "test -d \"${REPO}/.git\" && test -f \"${WORKTREE}/app.txt\" && test \"$TRAMMEL_TEST_REPO\" = \"${REPO}\" && test \"$TRAMMEL_TEST_WT\" = \"${WORKTREE}\""]
timeout = "10s"

[gates.metrics]
allow_bloat_reduction = true

[[gates.metrics.commands]]
id = "size-json"
cmd = ["sh", "-c", "bytes=$(wc -c < \"${WORKTREE}/app.txt\" | tr -d ' '); printf '{\"summary\":{\"bytes\":%s}}\n' \"$bytes\""]
timeout = "10s"
json_path = "summary.bytes"
direction = "higher_is_better"
min_gain = 5.0
max_regression = 0.0

[[gates.metrics.commands]]
id = "lines-regex"
cmd = ["sh", "-c", "lines=$(wc -l < \"${WORKTREE}/app.txt\" | tr -d ' '); printf 'lines=%s\n' \"$lines\""]
timeout = "10s"
parse_regex = "lines=([0-9]+)"
direction = "lower_is_better"
min_gain = 0.0
max_regression = 2.0
`
	if err := os.WriteFile(contractPath, []byte(contractBody), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Sufficient gain diff: replaces "ok" (3 bytes, 1 line) with "ok-improved" (12 bytes, 1 line):
	//    size-json: 3 -> 12 (delta +9 >= 5.0), lines-regex: 1 -> 1 (delta 0, no regression) -> PASS!
	gainDiff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+ok-improved
`
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", contractPath, "--diff", "-", "--stage", "final",
			"--db", dbPath, "--format", "json",
		}, strings.NewReader(gainDiff), &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("gain diff expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var v report.Verdict
		if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if len(v.Metrics) != 2 || v.Metrics[0].ID != "size-json" || v.Metrics[0].Delta != 9 {
			t.Fatalf("unexpected verdict metrics: %+v", v.Metrics)
		}
		// Verify runs.metrics_json was persisted in SQLite.
		sqlDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		var metricsJSON string
		if err := sqlDB.QueryRow("SELECT metrics_json FROM runs ORDER BY rowid DESC LIMIT 1").Scan(&metricsJSON); err != nil {
			sqlDB.Close()
			t.Fatalf("query runs.metrics_json: %v", err)
		}
		sqlDB.Close()
		if !strings.Contains(metricsJSON, `"id":"size-json"`) || !strings.Contains(metricsJSON, `"id":"lines-regex"`) {
			t.Fatalf("unexpected runs.metrics_json: %q", metricsJSON)
		}
	}

	// 2. Insufficient gain diff (anti-churn): replaces "ok" (3 bytes) with "ok!" (4 bytes, delta +1 < 5.0, net_loc=0) -> FAIL!
	churnDiff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+ok!
`
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", contractPath, "--diff", "-", "--stage", "final",
			"--db", dbPath, "--format", "json",
		}, strings.NewReader(churnDiff), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("churn diff expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "metrics.insufficient_gain") {
			t.Fatalf("expected metrics.insufficient_gain in verdict:\n%s", stdout.String())
		}
	}

	// 3. Anti-bloat path: contract where baseline has 2 lines ("a\nb\n")? Here app.txt has 1 line ("ok\n").
	//    Deleting the line ("ok\n" -> "") has net_loc=-1, BUT size-json regresses 3 -> 0 (max_regression=0) -> FAIL (metrics.regression)!
	regDiff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +0,0 @@
-ok
`
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", contractPath, "--diff", "-", "--stage", "final", "--format", "json",
		}, strings.NewReader(regDiff), &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("regression diff expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "metrics.regression") {
			t.Fatalf("expected metrics.regression in verdict:\n%s", stdout.String())
		}
	}

	// 4. Anti-bloat PASS: allow_bloat_reduction=true, max_regression=5.0, net_loc=-1 -> PASS even though delta < min_gain!
	bloatContractPath := filepath.Join(hostDir, "bloat.toml")
	bloatBody := strings.Replace(contractBody, "max_regression = 0.0", "max_regression = 5.0", 1)
	if err := os.WriteFile(bloatContractPath, []byte(bloatBody), 0o644); err != nil {
		t.Fatal(err)
	}
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"verify", "--contract", bloatContractPath, "--diff", "-", "--stage", "final", "--format", "json",
		}, strings.NewReader(regDiff), &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("anti-bloat diff expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
	}
}
