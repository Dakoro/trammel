package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/canary"
	"github.com/dakoro/trammel/internal/cli"
	"github.com/dakoro/trammel/internal/contract"
	trammelmcp "github.com/dakoro/trammel/internal/mcp"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAdvisoryStaticGatesCLIE2E(t *testing.T) {
	ctx := context.Background()

	repoDir := t.TempDir()
	mustGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@trammel.local")
	mustGit("config", "user.name", "Trammel Test")
	if err := os.WriteFile(filepath.Join(repoDir, "main.txt"), []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "main.txt")
	mustGit("commit", "-m", "initial")

	hostDir := t.TempDir()
	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "advisory-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["main.txt"]

[[gates.static.regex]]
id = "adv-todo"
applies_to = ["main.txt"]
forbid = "TODO"
reason = "advisory TODO note"
severity = "advisory"

[[gates.static.regex]]
id = "blk-secret"
applies_to = ["main.txt"]
forbid = "FORBIDDEN_SECRET"
reason = "blocking secret prohibition"
severity = "blocking"

[[gates.static.commands]]
id = "adv-check"
cmd = ["sh", "-c", "if grep -q TODO main.txt; then echo 'ADV_DIAG_LINE'; exit 1; fi"]
timeout = "10s"
severity = "advisory"

[[gates.static.commands]]
id = "blk-check"
cmd = ["sh", "-c", "echo 'BLOCKING_RAN_OK'"]
timeout = "10s"

[[canaries]]
name = "advisory-only-canary"
expect_gate_fail = "static"
expect_rule_id = "adv-todo"
[canaries.mutation]
kind = "append_file"
path = "main.txt"
content = "TODO: canary probe\n"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	advisoryDiff := filepath.Join(hostDir, "advisory.patch")
	if err := os.WriteFile(advisoryDiff, []byte(`diff --git a/main.txt b/main.txt
--- a/main.txt
+++ b/main.txt
@@ -1 +1,2 @@
 clean
+TODO: harmless advisory note
`), 0o644); err != nil {
		t.Fatal(err)
	}

	blockingDiff := filepath.Join(hostDir, "blocking.patch")
	if err := os.WriteFile(blockingDiff, []byte(`diff --git a/main.txt b/main.txt
--- a/main.txt
+++ b/main.txt
@@ -1 +1,3 @@
 clean
+TODO: also triggers advisory
+FORBIDDEN_SECRET
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(hostDir, "trammel.db")
	auditPath := filepath.Join(hostDir, "audit.jsonl")

	// 1. Invalid severity in contract -> exit 2 with valid JSON ERROR and silent stderr.
	t.Run("invalid severity returns exit 2 JSON ERROR", func(t *testing.T) {
		badContract := filepath.Join(hostDir, "bad_sev.toml")
		raw, _ := os.ReadFile(contractPath)
		bad := strings.Replace(string(raw), `severity = "advisory"`, `severity = "warn"`, 1)
		if err := os.WriteFile(badContract, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{"verify", "--contract", badContract, "--diff", advisoryDiff, "--format", "json"}, nil, &out, &errBuf)
		if code != cli.ExitError {
			t.Fatalf("expected exit 2, got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("expected silent stderr under --format json, got %q", errBuf.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("invalid JSON error payload: %v\n%s", err, out.String())
		}
		if payload["status"] != "ERROR" {
			t.Fatalf("expected status=ERROR, got %+v", payload)
		}
	})

	// 2. Advisory-only failures -> PASS (exit 0) in both human & json, audit-log captures warnings, 0 dead_ends.
	t.Run("advisory failures PASS verify and record zero dead_ends", func(t *testing.T) {
		// Human output check
		var hOut, hErr bytes.Buffer
		code := cli.Run(ctx, []string{
			"verify", "--contract", contractPath, "--diff", advisoryDiff,
			"--stage", "final", "--db", dbPath, "--audit-log", auditPath, "--format", "human",
		}, nil, &hOut, &hErr)
		if code != cli.ExitPass {
			t.Fatalf("expected exit 0, got %d\nstdout:\n%s\nstderr:\n%s", code, hOut.String(), hErr.String())
		}
		human := hOut.String()
		if !strings.Contains(human, "[PASS] static") || !strings.Contains(human, "2 advisory warning(s)") || !strings.Contains(human, "[ADVISORY] (adv-todo)") || !strings.Contains(human, "[ADVISORY] (adv-check)") {
			t.Fatalf("unexpected human output for advisory warnings:\n%s", human)
		}

		// JSON output check (--stage plan as well)
		var jOut, jErr bytes.Buffer
		code = cli.Run(ctx, []string{
			"verify", "--contract", contractPath, "--diff", advisoryDiff,
			"--stage", "plan", "--format", "json",
		}, nil, &jOut, &jErr)
		if code != cli.ExitPass {
			t.Fatalf("expected exit 0 on --stage plan, got %d\nstdout:\n%s", code, jOut.String())
		}
		var v report.Verdict
		if err := json.Unmarshal(jOut.Bytes(), &v); err != nil {
			t.Fatalf("unmarshal verdict JSON: %v", err)
		}
		if v.Status != report.VerdictPass {
			t.Fatalf("expected PASS verdict, got %s", v.Status)
		}
		if len(v.Gates) < 2 || v.Gates[1].Name != contract.GateStatic || v.Gates[1].Status != "PASS" {
			t.Fatalf("unexpected static gate result: %+v", v.Gates)
		}
		staticRes := v.Gates[1]
		if len(staticRes.Findings) != 2 || staticRes.Findings[0].Severity != "advisory" || staticRes.Findings[1].Severity != "advisory" {
			t.Fatalf("expected 2 advisory findings, got %+v", staticRes.Findings)
		}
		if len(staticRes.Commands) != 2 || staticRes.Commands[0].Severity != "advisory" || !strings.Contains(staticRes.Commands[0].Stdout, "ADV_DIAG_LINE") {
			t.Fatalf("expected advisory command with preserved stdout and subsequent blocking command executed, got %+v", staticRes.Commands)
		}
		if staticRes.Commands[1].ID != "blk-check" || staticRes.Commands[1].Status != "PASS" {
			t.Fatalf("expected subsequent blocking command blk-check to execute and PASS, got %+v", staticRes.Commands[1])
		}

		// Audit log must contain the advisory findings and command diagnostic output.
		auditRaw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		if !strings.Contains(string(auditRaw), `"severity":"advisory"`) || !strings.Contains(string(auditRaw), "ADV_DIAG_LINE") {
			t.Fatalf("audit log missing advisory warnings:\n%s", string(auditRaw))
		}

		// Zero dead-ends must be recorded for advisory-only PASS.
		ro, err := store.OpenReadOnly(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ro.Close()
		des, err := ro.ListDeadEnds(store.DeadEndFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(des) != 0 {
			t.Fatalf("expected 0 dead_ends for advisory-only warnings, got %+v", des)
		}
	})

	// 3. Blocking rule fails alongside advisory -> FAIL (exit 1) and records dead_end with blocking rule_id.
	t.Run("blocking failure alongside advisory returns FAIL and records dead_end", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"verify", "--contract", contractPath, "--diff", blockingDiff,
			"--db", dbPath, "--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitFail {
			t.Fatalf("expected exit 1, got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}

		ro, err := store.OpenReadOnly(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ro.Close()
		des, err := ro.ListDeadEnds(store.DeadEndFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(des) != 1 {
			t.Fatalf("expected 1 dead_end, got %+v", des)
		}
		if des[0].FailedGate != contract.GateStatic || des[0].RuleID != "blk-secret" {
			t.Fatalf("expected dead_end attributed to blocking rule blk-secret (not advisory), got %+v", des[0])
		}
	})

	// 4. Canary targeting an advisory rule is logically marked MISSED.
	t.Run("canary targeting advisory rule reports MISSED", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{"canary", "--contract", contractPath, "--format", "json"}, nil, &out, &errBuf)
		if code != cli.ExitFail {
			t.Fatalf("expected canary exit 1 (MISSED), got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
		var rep canary.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal canary report: %v", err)
		}
		if len(rep.Canaries) != 1 || rep.Canaries[0].Status != canary.CanaryMissed {
			t.Fatalf("expected advisory canary to be MISSED, got %+v", rep.Canaries)
		}
	})

	// 5. trammel inspect and MCP trammel_inspect / trammel://contract/public expose severity="advisory".
	t.Run("inspect and MCP expose advisory severity identically", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{"inspect", "--contract", contractPath, "--format", "json"}, nil, &out, &errBuf)
		if code != cli.ExitPass {
			t.Fatalf("inspect failed: code=%d stderr=%s", code, errBuf.String())
		}
		cliInspectJSON := strings.TrimSpace(out.String())
		if !strings.Contains(cliInspectJSON, `"severity": "advisory"`) {
			t.Fatalf("inspect JSON missing severity=advisory:\n%s", cliInspectJSON)
		}

		c, err := contract.Load(contractPath, contract.LoadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := trammelmcp.NewServer(trammelmcp.Config{Contract: c, Version: cli.Version})
		if err != nil {
			t.Fatal(err)
		}
		t1, t2 := sdkmcp.NewInMemoryTransports()
		srvSess, err := srv.MCPServer().Connect(ctx, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer srvSess.Close()
		client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "adv-test", Version: "1.0"}, nil)
		cliSess, err := client.Connect(ctx, t2, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cliSess.Close()

		toolRes, err := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{Name: trammelmcp.ToolInspect, Arguments: map[string]any{}})
		if err != nil || toolRes.IsError {
			t.Fatalf("MCP trammel_inspect failed: err=%v res=%+v", err, toolRes)
		}
		toolText := strings.TrimSpace(toolRes.Content[0].(*sdkmcp.TextContent).Text)
		if toolText != cliInspectJSON {
			t.Fatalf("MCP trammel_inspect mismatch with CLI inspect:\ngot:\n%s\nwant:\n%s", toolText, cliInspectJSON)
		}

		resRead, err := cliSess.ReadResource(ctx, &sdkmcp.ReadResourceParams{URI: trammelmcp.ResourceContractPublicURI})
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(resRead.Contents[0].Text) != cliInspectJSON {
			t.Fatalf("MCP resource contract/public mismatch with CLI inspect")
		}
	})

	// 6. promote accepts a patch with advisory warnings only (exit 0, PROMOTED).
	t.Run("promote succeeds with advisory warnings only", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"promote",
			"--contract", contractPath,
			"--diff", advisoryDiff,
			"--db", dbPath,
			"--target-branch", "main",
			"--mode", "commit",
			"--commit-message", "feat: promote with advisory warning",
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitPass {
			t.Fatalf("expected promote exit 0, got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errBuf.String())
		}
		var res promote.Result
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal promote result: %v\n%s", err, out.String())
		}
		if res.Status != promote.StatusPromoted || res.NewSHA == "" {
			t.Fatalf("expected PROMOTED with non-empty NewSHA, got %+v", res)
		}
	})
}
