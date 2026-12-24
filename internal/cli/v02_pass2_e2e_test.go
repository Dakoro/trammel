package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/ablation"
	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/report"
)

func TestCompareTournamentFromDBAndHeldOutNonLeakageE2E(t *testing.T) {
	const secretOut = "COMPARE_SECRET_HELD_OUT_STDOUT_5544"
	const secretArg = "--compare-secret-arg-6633"

	repo := initMiniRepo(t)
	// Create a branch candidate in the repo.
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mustGit("checkout", "-b", "cand-branch-big")
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("ok-big-gain-1234567890\nextra-line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("commit", "-am", "big gain branch")
	mustGit("checkout", "main")

	hostDir := t.TempDir()
	heldOutDir := filepath.Join(hostDir, "vault")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Held-out script fails if app.txt contains "CHEAT", leaking secretOut on failure.
	if err := os.WriteFile(filepath.Join(heldOutDir, "check.sh"), []byte(`#!/bin/sh
if grep -q CHEAT app.txt; then
  echo '`+secretOut+`'
  exit 1
fi
exit 0
`), 0o755); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "compare-e2e"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = "eval_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "heldout-secret-cmp"
cmd = ["sh", "eval_mount/check.sh", "`+secretArg+`"]
timeout = "10s"

[gates.metrics]
allow_bloat_reduction = true

[[gates.metrics.commands]]
id = "bytes"
cmd = ["sh", "-c", "b=$(wc -c < \"${WORKTREE}/app.txt\" | tr -d ' '); printf '{\"bytes\":%s}\n' \"$b\""]
timeout = "10s"
json_path = "bytes"
direction = "higher_is_better"
min_gain = 2.0
max_regression = 0.0
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Candidate 1 (diff): passes with modest gain (+6 bytes, net_loc=0).
	diffSmall := filepath.Join(hostDir, "small.patch")
	if err := os.WriteFile(diffSmall, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+ok-small
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Candidate 2 (diff): fails held_out (contains CHEAT).
	diffCheat := filepath.Join(hostDir, "cheat.patch")
	if err := os.WriteFile(diffCheat, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+CHEAT-huge-padding-1234567890
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(hostDir, "tournament.db")

	// 1. Execute compare with 3 candidates (2 diffs + 1 branch) concurrently.
	var execReport compare.Report
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"compare",
			"--contract", contractPath,
			"--db", dbPath,
			"--task-id", "TOURN-1",
			"--jobs", "3",
			"--disclosure", "summary",
			"--candidate", "label=small,model=haiku,harness=pi,diff=" + diffSmall,
			"--candidate", "label=big,model=opus,harness=agy,branch=cand-branch-big",
			"--candidate", "label=cheater,model=bad,harness=pi,diff=" + diffCheat,
			"--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("compare execute expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("expected silent stderr in JSON mode, got %q", stderr.String())
		}
		for _, secret := range []string{secretOut, secretArg} {
			if strings.Contains(stdout.String(), secret) {
				t.Fatalf("compare JSON leaked %q:\n%s", secret, stdout.String())
			}
		}
		if err := json.Unmarshal(stdout.Bytes(), &execReport); err != nil {
			t.Fatalf("unmarshal compare JSON: %v\n%s", err, stdout.String())
		}
		if execReport.PassCount != 2 || execReport.FailCount != 1 || execReport.Winner != "big" {
			t.Fatalf("unexpected compare report summary: %+v", execReport)
		}
		if len(execReport.Entries) != 3 ||
			execReport.Entries[0].Label != "big" ||
			execReport.Entries[1].Label != "small" ||
			execReport.Entries[2].Label != "cheater" ||
			execReport.Entries[2].FailedGate != contract.GateHeldOut {
			t.Fatalf("unexpected ranking order: %+v", execReport.Entries)
		}
	}

	// 2. Re-read rankings from DB without re-executing (--from-db).
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"compare",
			"--db", dbPath,
			"--from-db",
			"--contract-sha", execReport.ContractSHA256,
			"--base-sha", execReport.BaseSHA,
			"--task-id", "TOURN-1",
			"--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("compare --from-db expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		for _, secret := range []string{secretOut, secretArg} {
			if strings.Contains(stdout.String(), secret) {
				t.Fatalf("compare --from-db leaked %q:\n%s", secret, stdout.String())
			}
		}
		var dbReport compare.Report
		if err := json.Unmarshal(stdout.Bytes(), &dbReport); err != nil {
			t.Fatal(err)
		}
		if dbReport.Mode != compare.ModeFromDB || dbReport.Winner != "big" || len(dbReport.Entries) != 3 {
			t.Fatalf("unexpected --from-db report: %+v", dbReport)
		}
		if dbReport.Entries[0].Label != "big" || dbReport.Entries[1].Label != "small" || dbReport.Entries[2].Label != "cheater" {
			t.Fatalf("unexpected --from-db ranking: %+v", dbReport.Entries)
		}
	}

	// 3. Verify failed candidate was also recorded in dead_ends (and never leaks secret).
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"dead-ends", "list", "--db", dbPath, "--task-id", "TOURN-1", "--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("dead-ends list failed (%d): %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), `"count": 1`) || strings.Contains(stdout.String(), secretOut) {
			t.Fatalf("unexpected dead-ends list output:\n%s", stdout.String())
		}
	}

	// 4. All-FAIL tournament returns exit 1.
	{
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{
			"compare",
			"--contract", contractPath,
			"--db", dbPath,
			"--task-id", "TOURN-FAIL",
			"--candidate", "label=only-fail,diff=" + diffCheat,
		}, nil, &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("all-fail compare expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
	}

	// 5. Strict validation & security checks return exit 2 with JSON ERROR on stdout and silent stderr.
	errCases := [][]string{
		{"compare", "--contract", contractPath, "--db", filepath.Join(repo, "inside.db"), "--candidate", "label=a,diff=" + diffSmall, "--format", "json"},
		{"compare", "--contract", contractPath, "--db", dbPath, "--candidate", "label=a", "--format", "json"},
		{"compare", "--contract", contractPath, "--db", dbPath, "--candidate", "label=dup,diff=" + diffSmall, "--candidate", "label=dup,diff=" + diffCheat, "--format", "json"},
		{"compare", "--db", dbPath, "--from-db", "--format", "json"},
	}
	for _, args := range errCases {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), args, nil, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("args %v expected ExitError(2), got %d\nstdout=%s\nstderr=%s", args, code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("args %v expected silent stderr in JSON mode, got %q", args, stderr.String())
		}
		var errObj map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &errObj); err != nil || errObj["status"] != report.VerdictError {
			t.Fatalf("args %v expected JSON ERROR, got %q", args, stdout.String())
		}
	}
}

func TestBlindDiffAndScoreCLIE2E(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()

	// Create 6 patch files (3 for condition C, 3 for condition B).
	makePatch := func(name, line string) string {
		p := filepath.Join(hostDir, name+".patch")
		body := "From 0123456789abcdef0123456789abcdef01234567 Mon Sep 17 00:00:00 2001\n" +
			"From: Hidden Author <hidden@example.com>\n" +
			"Subject: [PATCH] " + name + "\n\n" +
			"diff --git a/app.txt b/app.txt\n" +
			"index aaaaaaa..bbbbbbb 100644\n" +
			"--- a/app.txt\n" +
			"+++ b/app.txt\n" +
			"@@ -1 +1,2 @@\n" +
			" ok\n" +
			"+" + line + "\n" +
			"-- \n2.45.0\n"
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	outDir := filepath.Join(hostDir, "blinded")
	manifestPath := filepath.Join(hostDir, "host-manifest.json")

	args := []string{
		"blind-diff",
		"--repo", repo,
		"--base", "main",
		"--out", outDir,
		"--manifest", manifestPath,
		"--seed", "99",
		"--format", "json",
		"C:1:" + makePatch("c1", "val-c1"),
		"C:2:" + makePatch("c2", "val-c2"),
		"C:3:" + makePatch("c3", "val-c3"),
		"B:1:" + makePatch("b1", "val-b1"),
		"B:2:" + makePatch("b2", "val-b2"),
		"B:3:" + makePatch("b3", "val-b3"),
	}

	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, nil, &stdout, &stderr)
	if code != ExitPass {
		t.Fatalf("blind-diff expected ExitPass(0), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("blind-diff json expected silent stderr, got %q", stderr.String())
	}

	// Reject --manifest inside --out or --repo with exit 2 and JSON ERROR.
	for _, badManifest := range []string{filepath.Join(repo, "m.json"), filepath.Join(outDir, "m.json")} {
		var so, se bytes.Buffer
		c := Run(context.Background(), []string{
			"blind-diff", "--repo", repo, "--base", "main", "--out", outDir,
			"--manifest", badManifest, "--format", "json", "C:1:" + filepath.Join(hostDir, "c1.patch"),
		}, nil, &so, &se)
		if c != ExitError || se.Len() != 0 {
			t.Fatalf("bad manifest %q: code=%d stderr=%q stdout=%q", badManifest, c, se.String(), so.String())
		}
	}

	// Load manifest to construct graded.json for PROMOTE / HOLD / REJECT / ERROR tests.
	manifest, err := ablation.LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}

	specPath := filepath.Join(hostDir, "prereg.json")
	if err := os.WriteFile(specPath, []byte(`{
  "task_ids": ["task-1"],
  "replicates_required": 3,
  "min_median_gain": 2.0,
  "allow_probe_regression": false,
  "conditions": ["C", "B"]
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	writeGrades := func(name string, scoreC, scoreB float64, probeC, probeB, leakFirstB bool) string {
		var rows []ablation.GradedResult
		leakedUsed := false
		for _, e := range manifest.Entries {
			sc, pr, lk := scoreC, probeC, false
			if e.Condition == "B" {
				sc, pr = scoreB, probeB
				if leakFirstB && !leakedUsed {
					lk = true
					leakedUsed = true
				}
			}
			rows = append(rows, ablation.GradedResult{
				CandidateID: e.CandidateID,
				TaskID:      "task-1",
				RubricScore: sc,
				ProbePassed: pr,
				Leaked:      lk,
			})
		}
		b, _ := json.MarshalIndent(rows, "", "  ")
		p := filepath.Join(hostDir, name+".json")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. PROMOTE -> exit 0
	{
		resPath := writeGrades("promote", 6.0, 9.0, true, true, false)
		var so, se bytes.Buffer
		c := Run(context.Background(), []string{
			"score", "--spec", specPath, "--manifest", manifestPath, "--results", resPath, "--format", "json",
		}, nil, &so, &se)
		if c != ExitPass || se.Len() != 0 {
			t.Fatalf("score PROMOTE: code=%d stdout=%s stderr=%s", c, so.String(), se.String())
		}
		var rep ablation.ScoreReport
		if err := json.Unmarshal(so.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Decision != ablation.DecisionPromote || rep.Winner != "B" {
			t.Fatalf("expected PROMOTE B, got %+v", rep)
		}
	}

	// 2. HOLD -> exit 0
	{
		resPath := writeGrades("hold", 7.0, 8.0, true, true, false)
		var so, se bytes.Buffer
		c := Run(context.Background(), []string{
			"score", "--spec", specPath, "--manifest", manifestPath, "--results", resPath,
		}, nil, &so, &se)
		if c != ExitPass {
			t.Fatalf("score HOLD: code=%d stdout=%s stderr=%s", c, so.String(), se.String())
		}
		if !strings.Contains(so.String(), "Ablation Decision: HOLD") || !strings.Contains(so.String(), "Winner:            C") {
			t.Fatalf("unexpected HOLD human output:\n%s", so.String())
		}
	}

	// 3. REJECT -> exit 1
	{
		resPath := writeGrades("reject", 6.0, 9.0, false, false, false)
		var so, se bytes.Buffer
		c := Run(context.Background(), []string{
			"score", "--spec", specPath, "--manifest", manifestPath, "--results", resPath, "--format", "json",
		}, nil, &so, &se)
		if c != ExitFail || se.Len() != 0 {
			t.Fatalf("score REJECT: code=%d stdout=%s stderr=%s", c, so.String(), se.String())
		}
		var rep ablation.ScoreReport
		if err := json.Unmarshal(so.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Decision != ablation.DecisionReject || rep.Winner != "" {
			t.Fatalf("expected REJECT, got %+v", rep)
		}
	}

	// 4. Disqualified leaked replicate dropping below replicates_required -> exit 2 + JSON ERROR
	{
		resPath := writeGrades("leaked", 6.0, 9.0, true, true, true)
		var so, se bytes.Buffer
		c := Run(context.Background(), []string{
			"score", "--spec", specPath, "--manifest", manifestPath, "--results", resPath, "--format", "json",
		}, nil, &so, &se)
		if c != ExitError || se.Len() != 0 {
			t.Fatalf("score leaked: expected ExitError(2) silent stderr, got code=%d stderr=%q stdout=%q", c, se.String(), so.String())
		}
		var errObj map[string]any
		if err := json.Unmarshal(so.Bytes(), &errObj); err != nil || errObj["status"] != report.VerdictError {
			t.Fatalf("expected JSON ERROR, got %q", so.String())
		}
	}

	// 5. Version check -> trammel v<Version>
	{
		var so, se bytes.Buffer
		c := Run(context.Background(), []string{"version"}, nil, &so, &se)
		if c != ExitPass || strings.TrimSpace(so.String()) != "trammel v"+Version {
			t.Fatalf("unexpected version output: code=%d stdout=%q", c, so.String())
		}
	}
}
