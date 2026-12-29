package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/cli"
	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/escalate"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
)

func initTestRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repoDir := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@trammel.local")
	mustGit("config", "user.name", "Trammel Test")
	for rel, content := range files {
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustGit("add", ".")
	mustGit("commit", "-m", "initial")
	return repoDir
}

func writeDiffFile(t *testing.T, dir, name, oldLine, newLines string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	newCount := strings.Count(newLines, "\n")
	var plusBody strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(newLines, "\n"), "\n") {
		plusBody.WriteString("+" + line + "\n")
	}
	patch := fmt.Sprintf("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1,1 +1,%d @@\n-%s\n%s",
		newCount, oldLine, plusBody.String())
	if err := os.WriteFile(p, []byte(patch), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestV04QueryBudgetBlockOpaqueRedactionAndProbingE2E(t *testing.T) {
	ctx := context.Background()

	t.Run("max_queries_per_task block mode, re-run allowed, canary unaffected, missing db/task rejected", func(t *testing.T) {
		repoDir := initTestRepo(t, map[string]string{"app.txt": "v0\n"})
		hostDir := t.TempDir()
		heldOutDir := filepath.Join(hostDir, "ho")
		if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
			t.Fatal(err)
		}
		counterFile := filepath.Join(hostDir, "ho_invocations.log")
		script := fmt.Sprintf(`#!/bin/sh
echo "run" >> %q
if grep -q BAD app.txt; then
  echo "SECRET_HO_FAIL_OUTPUT"
  exit 1
fi
exit 0
`, counterFile)
		if err := os.WriteFile(filepath.Join(heldOutDir, "check.sh"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		contractPath := filepath.Join(hostDir, "trammel.toml")
		if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "budget-block-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = ".ho"
disclosure = "summary"
max_queries_per_task = 2
on_budget_exceeded = "block"
redact_rule_ids = true

[[gates.held_out.commands]]
id = "real-secret-heldout-suite"
cmd = ["sh", ".ho/check.sh"]
timeout = "10s"

[[canaries]]
name = "catch-bad"
expect_gate_fail = "held_out"
expect_rule_id = "real-secret-heldout-suite"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "BAD\n"
`), 0o644); err != nil {
			t.Fatal(err)
		}

		dbPath := filepath.Join(hostDir, "trammel.db")
		auditPath := filepath.Join(hostDir, "audit.jsonl")
		diff1 := writeDiffFile(t, hostDir, "d1.patch", "v0", "GOOD_1\n")
		diff2 := writeDiffFile(t, hostDir, "d2.patch", "v0", "BAD_2\n")
		diff3 := writeDiffFile(t, hostDir, "d3.patch", "v0", "GOOD_3\n")

		// 1. Omitting --db or --task-id must fail closed with exit_code=2 and JSON reason.
		for _, badArgs := range [][]string{
			{"verify", "--contract", contractPath, "--diff", diff1, "--format", "json"},
			{"verify", "--contract", contractPath, "--diff", diff1, "--db", dbPath, "--format", "json"},
			{"verify", "--contract", contractPath, "--diff", diff1, "--task-id", "t1", "--format", "json"},
		} {
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, badArgs, nil, &out, &errBuf)
			if code != cli.ExitError {
				t.Fatalf("args=%v: expected exit 2, got %d (out=%s err=%s)", badArgs, code, out.String(), errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("args=%v: expected silent stderr under --format json, got %q", badArgs, errBuf.String())
			}
			if !strings.Contains(out.String(), cli.ReasonHeldOutBudgetRequiresDBAndTaskID) {
				t.Fatalf("args=%v: expected reason %q, got:\n%s", badArgs, cli.ReasonHeldOutBudgetRequiresDBAndTaskID, out.String())
			}
		}

		// 2. Diff 1 (PASS) consumes slot 1/2.
		{
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, []string{
				"verify", "--contract", contractPath, "--diff", diff1,
				"--db", dbPath, "--task-id", "task-budget", "--audit-log", auditPath, "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitPass {
				t.Fatalf("diff1 expected exit 0, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
			}
		}

		// 3. Diff 2 (FAIL) consumes slot 2/2 AND verifies redact_rule_ids -> ho-01 (not real ID).
		{
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, []string{
				"verify", "--contract", contractPath, "--diff", diff2,
				"--db", dbPath, "--task-id", "task-budget", "--audit-log", auditPath, "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitFail {
				t.Fatalf("diff2 expected exit 1, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
			}
			if strings.Contains(out.String(), "real-secret-heldout-suite") || strings.Contains(out.String(), "SECRET_HO_FAIL_OUTPUT") {
				t.Fatalf("summary output with redact_rule_ids=true leaked real rule_id or secret:\n%s", out.String())
			}
			if !strings.Contains(out.String(), `"rule_id": "ho-01"`) {
				t.Fatalf("expected pseudonymized rule_id ho-01 in stdout JSON:\n%s", out.String())
			}

			// Verify dead_ends table has ho-01 (not real rule_id).
			st, err := store.OpenReadOnly(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			des, err := st.ListDeadEnds(store.DeadEndFilter{TaskID: "task-budget"})
			_ = st.Close()
			if err != nil || len(des) != 1 || des[0].RuleID != "ho-01" {
				t.Fatalf("expected dead_ends rule_id=ho-01, got %+v err=%v", des, err)
			}
		}

		// Count held_out executions so far (should be 2).
		invBefore, _ := os.ReadFile(counterFile)
		if count := len(strings.Split(strings.TrimSpace(string(invBefore)), "\n")); count != 2 {
			t.Fatalf("expected 2 held_out invocations before diff3, got %d", count)
		}

		// 4. Diff 3 (new distinct diff) must be BLOCKED with exit_code=2, held_out NOT executed, audit logged.
		{
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, []string{
				"verify", "--contract", contractPath, "--diff", diff3,
				"--db", dbPath, "--task-id", "task-budget", "--audit-log", auditPath, "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitError {
				t.Fatalf("diff3 expected exit 2, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("diff3 expected silent stderr under --format json, got %q", errBuf.String())
			}
			var v report.Verdict
			if err := json.Unmarshal(out.Bytes(), &v); err != nil {
				t.Fatalf("unmarshal diff3 JSON: %v\n%s", err, out.String())
			}
			if v.Status != report.VerdictError || v.Reason != cli.ReasonHeldOutQueryBudgetExceeded {
				t.Fatalf("expected ERROR + %q, got %+v", cli.ReasonHeldOutQueryBudgetExceeded, v)
			}

			// held_out script must NOT have been executed for diff3.
			invAfter, _ := os.ReadFile(counterFile)
			if count := len(strings.Split(strings.TrimSpace(string(invAfter)), "\n")); count != 2 {
				t.Fatalf("held_out was executed despite block budget! count=%d", count)
			}
		}

		// 5. Re-running diff1 (already evaluated) via verify AND promote must succeed!
		{
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, []string{
				"verify", "--contract", contractPath, "--diff", diff1,
				"--db", dbPath, "--task-id", "task-budget", "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitPass {
				t.Fatalf("re-run diff1 expected exit 0, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
			}

			out.Reset()
			errBuf.Reset()
			code = cli.Run(ctx, []string{
				"promote", "--contract", contractPath, "--diff", diff1,
				"--db", dbPath, "--task-id", "task-budget", "--dry-run", "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitPass {
				t.Fatalf("promote dry-run on already-evaluated diff1 expected exit 0, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
			}
			var pres promote.Result
			if err := json.Unmarshal(out.Bytes(), &pres); err != nil {
				t.Fatal(err)
			}
			if pres.Status != promote.StatusReady {
				t.Fatalf("expected READY promote on re-run diff1, got %+v", pres)
			}
		}

		// 6. Verify audit log kept real rule_id AND logged budget_exceeded event.
		auditData, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		auditStr := string(auditData)
		if !strings.Contains(auditStr, "real-secret-heldout-suite") {
			t.Fatalf("audit log missing real rule_id:\n%s", auditStr)
		}
		if !strings.Contains(auditStr, `"budget_exceeded":true`) || !strings.Contains(auditStr, cli.ReasonHeldOutQueryBudgetExceeded) {
			t.Fatalf("audit log missing budget_exceeded block record:\n%s", auditStr)
		}

		// 7. trammel canary must NOT be affected by max_queries_per_task and must still match real expect_rule_id.
		{
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, []string{
				"canary", "--contract", contractPath, "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitPass {
				t.Fatalf("canary expected exit 0 despite max_queries_per_task, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
			}
		}
	})

	t.Run("on_budget_exceeded opaque mode switches 3rd diff to opaque and logs budget_exceeded", func(t *testing.T) {
		repoDir := initTestRepo(t, map[string]string{"app.txt": "v0\n"})
		hostDir := t.TempDir()
		heldOutDir := filepath.Join(hostDir, "ho")
		if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(heldOutDir, "check.sh"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		contractPath := filepath.Join(hostDir, "trammel.toml")
		if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "budget-opaque-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = ".ho"
disclosure = "summary"
max_queries_per_task = 2
on_budget_exceeded = "opaque"

[[gates.held_out.commands]]
id = "secret-opaque-suite"
cmd = ["sh", ".ho/check.sh"]
timeout = "10s"
`), 0o644); err != nil {
			t.Fatal(err)
		}

		dbPath := filepath.Join(hostDir, "trammel.db")
		auditPath := filepath.Join(hostDir, "audit.jsonl")
		d1 := writeDiffFile(t, hostDir, "d1.patch", "v0", "A1\n")
		d2 := writeDiffFile(t, hostDir, "d2.patch", "v0", "A2\n")
		d3 := writeDiffFile(t, hostDir, "d3.patch", "v0", "A3\n")

		for _, df := range []string{d1, d2} {
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, []string{
				"verify", "--contract", contractPath, "--diff", df,
				"--db", dbPath, "--task-id", "t-op", "--audit-log", auditPath, "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitFail {
				t.Fatalf("expected FAIL on %s, got %d", df, code)
			}
			if !strings.Contains(out.String(), "secret-opaque-suite") {
				t.Fatalf("expected summary disclosure with rule_id within budget, got:\n%s", out.String())
			}
		}

		// 3rd diff must run (exit 1 FAIL) but force opaque disclosure (no rule_id, disclosure=opaque).
		var out3, err3 bytes.Buffer
		code := cli.Run(ctx, []string{
			"verify", "--contract", contractPath, "--diff", d3,
			"--db", dbPath, "--task-id", "t-op", "--audit-log", auditPath, "--format", "json",
		}, nil, &out3, &err3)
		if code != cli.ExitFail {
			t.Fatalf("diff3 opaque expected exit 1, got %d (out=%s err=%s)", code, out3.String(), err3.String())
		}
		var v3 report.Verdict
		if err := json.Unmarshal(out3.Bytes(), &v3); err != nil {
			t.Fatal(err)
		}
		if v3.Disclosure != contract.DisclosureOpaque {
			t.Fatalf("expected disclosure forced to opaque on budget exceeded, got %q", v3.Disclosure)
		}
		if strings.Contains(out3.String(), "secret-opaque-suite") {
			t.Fatalf("opaque fallback leaked rule_id:\n%s", out3.String())
		}

		// Audit log must have budget_exceeded:true on the 3rd line.
		auditLines := readAuditLines(t, auditPath)
		if len(auditLines) != 3 || !auditLines[2].BudgetExceeded {
			t.Fatalf("expected 3rd audit line to have budget_exceeded=true, got %+v", auditLines)
		}
	})

	t.Run("Wiedmann micro-diff burst triggers probing_suspected in audit log and forces opaque", func(t *testing.T) {
		repoDir := initTestRepo(t, map[string]string{"app.txt": "v0\n"})
		hostDir := t.TempDir()
		heldOutDir := filepath.Join(hostDir, "ho")
		if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(heldOutDir, "check.sh"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		contractPath := filepath.Join(hostDir, "trammel.toml")
		if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "probing-burst-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = ".ho"
disclosure = "summary"

[[gates.held_out.commands]]
id = "probed-suite"
cmd = ["sh", ".ho/check.sh"]
timeout = "10s"
`), 0o644); err != nil {
			t.Fatal(err)
		}

		dbPath := filepath.Join(hostDir, "trammel.db")
		auditPath := filepath.Join(hostDir, "audit.jsonl")

		// Submit 4 distinct micro-diffs touching the exact same file set ["app.txt"] with |delta net_loc| <= 5.
		for i := 1; i <= 4; i++ {
			df := writeDiffFile(t, hostDir, fmt.Sprintf("m%d.patch", i), "v0", fmt.Sprintf("probe_%d\nline_b\n", i))
			var out, errBuf bytes.Buffer
			code := cli.Run(ctx, []string{
				"verify", "--contract", contractPath, "--diff", df,
				"--db", dbPath, "--task-id", "task-probe", "--audit-log", auditPath, "--format", "json",
			}, nil, &out, &errBuf)
			if code != cli.ExitFail {
				t.Fatalf("micro-diff %d expected exit 1, got %d", i, code)
			}
			var v report.Verdict
			if err := json.Unmarshal(out.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
			if i < 4 {
				if v.Disclosure != contract.DisclosureSummary {
					t.Fatalf("micro-diff %d expected summary before burst threshold, got %q", i, v.Disclosure)
				}
			} else {
				if v.Disclosure != contract.DisclosureOpaque {
					t.Fatalf("micro-diff 4 expected forced opaque disclosure, got %q", v.Disclosure)
				}
				if strings.Contains(out.String(), "probed-suite") || strings.Contains(out.String(), "probing_suspected") {
					t.Fatalf("4th micro-diff public output leaked rule_id or probing flag:\n%s", out.String())
				}
			}
		}

		auditLines := readAuditLines(t, auditPath)
		if len(auditLines) != 4 || !auditLines[3].ProbingSuspected {
			t.Fatalf("expected 4th audit record to have probing_suspected=true, got %+v", auditLines)
		}
	})
}

func TestV04LadderDisclosureMetricsHighWaterE2E(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t, map[string]string{"app.txt": "100\n"})
	hostDir := t.TempDir()
	heldOutDir := filepath.Join(hostDir, "ho")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(heldOutDir, "ho.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "ladder-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = ".ho"
disclosure = "summary"

[[gates.held_out.commands]]
id = "ho-ladder-secret"
cmd = ["sh", ".ho/ho.sh"]
timeout = "10s"

[[gates.metrics.commands]]
id = "throughput"
cmd = ["sh", "-c", "printf '{\"tps\": %s}\n' \"$(cat app.txt)\""]
json_path = "tps"
direction = "higher_is_better"
min_gain = 2.0
max_regression = 0.0
timeout = "10s"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(hostDir, "trammel.db")
	auditPath := filepath.Join(hostDir, "audit.jsonl")

	runLadder := func(val string) (int, report.Verdict, string) {
		t.Helper()
		df := writeDiffFile(t, hostDir, "val_"+val+".patch", "100", val+"\n")
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"verify", "--contract", contractPath, "--diff", df,
			"--disclosure", "ladder",
			"--db", dbPath, "--task-id", "task-ladder",
			"--audit-log", auditPath, "--format", "json",
		}, nil, &out, &errBuf)
		var v report.Verdict
		if err := json.Unmarshal(out.Bytes(), &v); err != nil {
			t.Fatalf("unmarshal ladder output for %s: %v\n%s", val, err, out.String())
		}
		return code, v, out.String()
	}

	// 1. Candidate 110 (+10 over baseline 100 >= min_gain 2) -> revealed & high-water set to 110.
	code1, v1, raw1 := runLadder("110")
	if code1 != cli.ExitPass {
		t.Fatalf("run 110 expected PASS, got %d (%s)", code1, raw1)
	}
	if len(v1.Metrics) != 1 || v1.Metrics[0].Masked || v1.Metrics[0].Candidate != 110 || v1.Metrics[0].LadderStatus != gates.LadderStatusImproved {
		t.Fatalf("expected revealed metric 110, got %+v", v1.Metrics)
	}

	// 2. Candidate 105 (+5 over baseline, passes gate, but WORSE than high-water 110) -> masked NO_IMPROVEMENT!
	code2, v2, raw2 := runLadder("105")
	if code2 != cli.ExitPass {
		t.Fatalf("run 105 expected PASS, got %d (%s)", code2, raw2)
	}
	if len(v2.Metrics) != 1 || !v2.Metrics[0].Masked || v2.Metrics[0].LadderStatus != gates.LadderStatusNoImprovement {
		t.Fatalf("expected masked NO_IMPROVEMENT for 105 vs high-water 110, got %+v", v2.Metrics)
	}
	if strings.Contains(raw2, "105") {
		t.Fatalf("ladder public JSON leaked non-improving candidate value 105:\n%s", raw2)
	}

	// 3. Candidate 115 (+5 over high-water 110 >= min_gain 2) -> revealed & high-water updated to 115!
	code3, v3, raw3 := runLadder("115")
	if code3 != cli.ExitPass {
		t.Fatalf("run 115 expected PASS, got %d (%s)", code3, raw3)
	}
	if len(v3.Metrics) != 1 || v3.Metrics[0].Masked || v3.Metrics[0].Candidate != 115 || v3.Metrics[0].LadderStatus != gates.LadderStatusImproved {
		t.Fatalf("expected revealed metric 115, got %+v", v3.Metrics)
	}

	// Audit log must preserve exact numeric values for all 3 runs including 105.
	auditLines := readAuditLines(t, auditPath)
	if len(auditLines) != 3 || auditLines[1].Metrics[0].Candidate != 105 {
		t.Fatalf("expected audit log to preserve exact candidate=105 on run 2, got %+v", auditLines)
	}

	// Verify metric_high_water in SQLite was updated to 115.
	c, err := contract.Load(contractPath, contract.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	hw, err := st.GetMetricHighWaters(c.SHA256, v3.BaseSHA, "task-ladder")
	_ = st.Close()
	if err != nil || hw["throughput"] != 115 {
		t.Fatalf("expected metric_high_water[throughput]=115, got %+v err=%v", hw, err)
	}
}

func TestV04EscalateCLIE2E(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t, map[string]string{"app.txt": "hello\n"})
	hostDir := t.TempDir()
	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "escalate-cli-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	evFile := filepath.Join(hostDir, "ev.txt")
	if err := os.WriteFile(evFile, []byte("ambiguous spec detail\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(hostDir, "escalations.jsonl")

	// 1. Valid CLI JSON invocation -> exit 0.
	var stdout, stderr bytes.Buffer
	code := cli.Run(ctx, []string{
		"escalate",
		"--contract", contractPath,
		"--reason", "insufficient_spec",
		"--evidence-file", evFile,
		"--out", outFile,
		"--task-id", "t-esc",
		"--model", "m1",
		"--harness", "h1",
		"--format", "json",
	}, nil, &stdout, &stderr)
	if code != cli.ExitPass || stderr.Len() != 0 {
		t.Fatalf("escalate CLI expected exit 0 and empty stderr, got code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var sum escalate.Summary
	if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
		t.Fatalf("unmarshal escalate CLI JSON: %v\n%s", err, stdout.String())
	}
	if sum.Status != "ESCALATED" || sum.Reason != "insufficient_spec" || sum.EscalationID == "" {
		t.Fatalf("unexpected escalate summary: %+v", sum)
	}

	// 2. --out inside repo under --format json -> exit 2, JSON ERROR, silent stderr.
	stdout.Reset()
	stderr.Reset()
	code = cli.Run(ctx, []string{
		"escalate",
		"--contract", contractPath,
		"--reason", "spec_conflict",
		"--evidence-file", evFile,
		"--out", filepath.Join(repoDir, "bad.jsonl"),
		"--format", "json",
	}, nil, &stdout, &stderr)
	if code != cli.ExitError || stderr.Len() != 0 {
		t.Fatalf("expected exit 2 + silent stderr, got code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status": "ERROR"`) {
		t.Fatalf("expected JSON ERROR payload, got:\n%s", stdout.String())
	}
}

func readAuditLines(t *testing.T, auditPath string) []report.Verdict {
	t.Helper()
	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatalf("open audit log %q: %v", auditPath, err)
	}
	defer f.Close()

	var out []report.Verdict
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var v report.Verdict
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("unmarshal audit line: %v", err)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
