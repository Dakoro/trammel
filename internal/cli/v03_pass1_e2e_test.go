package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/report"
	"github.com/dakoro/trammel/internal/store"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPromoteCLIE2EAutonomousRunIDAndJSONErrors(t *testing.T) {
	repo := initMiniRepo(t)
	mustGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	hostDir := t.TempDir()
	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "cli-promo-e2e"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[gates.hermeticity]
forbid_untracked = true
`), 0o644); err != nil {
		t.Fatal(err)
	}

	passDiff := filepath.Join(hostDir, "pass.patch")
	if err := os.WriteFile(passDiff, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+ok-via-run-id
`), 0o644); err != nil {
		t.Fatal(err)
	}

	failDiff := filepath.Join(hostDir, "fail.patch")
	if err := os.WriteFile(failDiff, []byte(`diff --git a/forbidden.txt b/forbidden.txt
new file mode 100644
--- /dev/null
+++ b/forbidden.txt
@@ -0,0 +1 @@
+nope
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(hostDir, "host.db")
	ctx := context.Background()

	// 1. Run `trammel verify --db ...` on both PASS and FAIL diffs to populate runs + run_diffs.
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"verify", "--contract", contractPath, "--diff", passDiff, "--db", dbPath, "--format", "json"}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("verify pass expected 0, got %d: stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	}
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"verify", "--contract", contractPath, "--diff", failDiff, "--db", dbPath, "--format", "json"}, nil, &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("verify fail expected 1, got %d: stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	}

	// Grab recorded run IDs and also synthesize a legacy v0.2 run without a run_diffs row.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := st.ListRuns(store.RunFilter{})
	if err != nil || len(runs) != 2 {
		t.Fatalf("expected 2 runs, got %d err=%v", len(runs), err)
	}
	var passRunID, failRunID string
	var baseSHA, contractSHA string
	for _, r := range runs {
		if r.Status == report.VerdictPass {
			passRunID = r.ID
			baseSHA = r.BaseSHA
			contractSHA = r.ContractSHA256
		} else if r.Status == report.VerdictFail {
			failRunID = r.ID
		}
	}
	legacyRunID, err := st.RecordRun(store.RunRecord{
		Command:             "verify",
		ContractName:        "cli-promo-e2e",
		ContractSHA256:      contractSHA,
		BaseRef:             "main",
		BaseSHA:             baseSHA,
		DiffSHA256:          strings.Repeat("a", 64),
		Stage:               "final",
		Disclosure:          "summary",
		Status:              report.VerdictPass,
		VerdictJSON:         "{}",
		RedactedVerdictJSON: "{}",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 2. Rejections (exit 2 with valid JSON ERROR on stdout and silent stderr):
	errCases := [][]string{
		{"promote", "--contract", contractPath, "--run-id", failRunID, "--db", dbPath, "--format", "json"},
		{"promote", "--contract", contractPath, "--run-id", legacyRunID, "--db", dbPath, "--format", "json"},
		{"promote", "--contract", contractPath, "--run-id", passRunID, "--format", "json"}, // missing --db
		{"promote", "--contract", contractPath, "--diff", passDiff, "--mode", "ff-merge", "--format", "json"},
		{"promote", "--contract", contractPath, "--diff", passDiff, "--db", filepath.Join(repo, "bad.db"), "--format", "json"},
	}
	for _, args := range errCases {
		var stdout, stderr bytes.Buffer
		code := Run(ctx, args, nil, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("args %v expected exit 2, got %d\nstdout=%s\nstderr=%s", args, code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("args %v expected silent stderr in JSON mode, got %q", args, stderr.String())
		}
		var errObj map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &errObj); err != nil || errObj["status"] != "ERROR" {
			t.Fatalf("args %v expected JSON ERROR, got %q", args, stdout.String())
		}
	}

	// 3. Autonomous `promote --run-id <passRunID>` with default commit message (omitted --commit-message)!
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{
			"promote",
			"--contract", contractPath,
			"--run-id", passRunID,
			"--db", dbPath,
			"--target-branch", "main",
			"--mode", "commit",
			"--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("promote --run-id expected 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("expected silent stderr in JSON mode, got %q", stderr.String())
		}
		var res promote.Result
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal promote JSON: %v\n%s", err, stdout.String())
		}
		if res.Status != promote.StatusPromoted || res.NewSHA == "" || res.NewSHA == baseSHA {
			t.Fatalf("unexpected promote result: %+v", res)
		}
		msg := mustGit("log", "-1", "--format=%B", res.NewSHA)
		if !strings.Contains(msg, "trammel promote: cli-promo-e2e") ||
			!strings.Contains(msg, "Trammel-Contract-SHA256: "+contractSHA) ||
			!strings.Contains(msg, "Trammel-Base-SHA: "+baseSHA) ||
			!strings.Contains(msg, "Trammel-Diff-SHA256: "+res.DiffSHA256) {
			t.Fatalf("unexpected default commit message/trailers:\n%s", msg)
		}
	}
}

func TestMCPServeCLIValidationAndStdioE2E(t *testing.T) {
	repo := initMiniRepo(t)
	hostDir := t.TempDir()
	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "mcp-cli-e2e"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	missingDB := filepath.Join(hostDir, "nonexistent.db")
	ctx := context.Background()

	// 1. Refuse missing --readonly, bad --transport, missing --db (without creating file), --db inside repo.
	badCases := [][]string{
		{"mcp", "serve", "--contract", contractPath},
		{"mcp", "serve", "--readonly", "--contract", contractPath, "--transport", "http"},
		{"mcp", "serve", "--readonly", "--contract", contractPath, "--db", missingDB},
		{"mcp", "serve", "--readonly", "--contract", contractPath, "--db", filepath.Join(repo, "inside.db")},
	}
	for _, args := range badCases {
		var stdout, stderr bytes.Buffer
		code := Run(ctx, args, bytes.NewReader(nil), &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("args %v expected ExitError(2), got %d (stdout=%q stderr=%q)", args, code, stdout.String(), stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("args %v must keep stdout clean for MCP JSON-RPC, got %q", args, stdout.String())
		}
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("mcp serve --readonly must never create missing --db, stat err=%v", err)
	}

	// 2. Real MCP client connected over stdio pipes to `trammel mcp serve --readonly`.
	dbPath := filepath.Join(hostDir, "existing.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	srvInR, srvInW := io.Pipe()
	srvOutR, srvOutW := io.Pipe()
	var srvStderr bytes.Buffer

	srvCtx, cancelSrv := context.WithCancel(ctx)
	doneCh := make(chan int, 1)
	go func() {
		defer srvOutW.Close()
		doneCh <- Run(srvCtx, []string{
			"mcp", "serve",
			"--readonly",
			"--contract", contractPath,
			"--db", dbPath,
			"--transport", "stdio",
		}, srvInR, srvOutW, &srvStderr)
	}()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "stdio-e2e-client", Version: "1.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.IOTransport{
		Reader: srvOutR,
		Writer: srvInW,
	}, nil)
	if err != nil {
		cancelSrv()
		t.Fatalf("MCP client connect over stdio pipes failed: %v (stderr=%q)", err, srvStderr.String())
	}

	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "trammel_inspect",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool trammel_inspect over stdio: %v", err)
	}
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("unexpected trammel_inspect result: %+v", res)
	}
	tc, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok || !strings.Contains(tc.Text, `"name": "mcp-cli-e2e"`) {
		t.Fatalf("unexpected trammel_inspect text: %+v", res.Content[0])
	}

	_ = session.Close()
	_ = srvInW.Close()
	cancelSrv()
	exitCode := <-doneCh
	if exitCode != ExitPass {
		t.Fatalf("mcp serve exited with %d (stderr=%q)", exitCode, srvStderr.String())
	}
}

func TestCompareFromDBWithContractAndIgnoredArtifactsE2E(t *testing.T) {
	repo := initMiniRepo(t)
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("__pycache__/\n.pytest_cache/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", ".gitignore")
	mustGit("commit", "-m", "add gitignore")

	hostDir := t.TempDir()
	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "ergo-e2e"
repo = "`+filepath.ToSlash(repo)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[[gates.frozen]]
id = "maybe-dirty-ignored"
cmd = ["sh", "-c", "if grep -q DIRTY_CACHE app.txt; then mkdir -p .pytest_cache && echo x > .pytest_cache/state; fi"]
timeout = "10s"

[gates.hermeticity]
forbid_untracked = true
forbid_ignored_artifacts = true
`), 0o644); err != nil {
		t.Fatal(err)
	}

	cleanPatch := filepath.Join(hostDir, "clean.patch")
	if err := os.WriteFile(cleanPatch, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+ok-clean
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dirtyCachePatch := filepath.Join(hostDir, "dirty_cache.patch")
	if err := os.WriteFile(dirtyCachePatch, []byte(`diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1 @@
-ok
+DIRTY_CACHE
`), 0o644); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(hostDir, "ergo.db")
	ctx := context.Background()

	// 1. Verify dirty_cache.patch fails hermeticity with hermeticity.ignored_artifact.
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"verify", "--contract", contractPath, "--diff", dirtyCachePatch, "--db", dbPath, "--task-id", "ERGO-1", "--label", "cache-polluter", "--format", "json"}, nil, &stdout, &stderr)
		if code != ExitFail {
			t.Fatalf("expected ExitFail(1) for ignored artifact, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var v report.Verdict
		if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, g := range v.Gates {
			for _, f := range g.Findings {
				if f.RuleID == gates.RuleHermeticityIgnoredArtifact {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("expected finding %q, got verdict: %+v", gates.RuleHermeticityIgnoredArtifact, v.Gates)
		}
	}

	// 2. Run compare execute (also verifies run_diffs is populated by compare).
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{
			"compare",
			"--contract", contractPath,
			"--db", dbPath,
			"--task-id", "ERGO-1",
			"--candidate", "label=clean-winner,diff=" + cleanPatch,
			"--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("compare execute expected 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
	}

	// 3. `compare --from-db --contract <path>` ranks both runs without needing --contract-sha!
	{
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{
			"compare",
			"--from-db",
			"--contract", contractPath,
			"--db", dbPath,
			"--task-id", "ERGO-1",
			"--format", "json",
		}, nil, &stdout, &stderr)
		if code != ExitPass {
			t.Fatalf("compare --from-db --contract expected 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var rep compare.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.PassCount != 1 || rep.FailCount != 1 || rep.Winner != "clean-winner" {
			t.Fatalf("unexpected compare --from-db --contract report: %+v", rep)
		}

		// Mutual exclusivity: providing BOTH --contract and --contract-sha -> exit 2 JSON ERROR.
		var errOut, errErr bytes.Buffer
		errCode := Run(ctx, []string{
			"compare",
			"--from-db",
			"--contract", contractPath,
			"--contract-sha", rep.ContractSHA256,
			"--db", dbPath,
			"--format", "json",
		}, nil, &errOut, &errErr)
		if errCode != ExitError || errErr.Len() != 0 {
			t.Fatalf("expected ExitError(2) with silent stderr for --contract + --contract-sha, got code=%d stderr=%q", errCode, errErr.String())
		}
	}

	// 4. Verify `compare` populated `run_diffs` so its winning run is autonomously promotable via --run-id!
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := st.ListRuns(store.RunFilter{TaskID: "ERGO-1"})
	if err != nil {
		t.Fatal(err)
	}
	var cmpPassRun store.RunRecord
	for _, r := range runs {
		if r.Command == "compare" && r.Status == report.VerdictPass {
			cmpPassRun = r
			break
		}
	}
	if cmpPassRun.ID == "" {
		t.Fatalf("expected compare PASS run in DB")
	}
	diffBytes, ok, err := st.GetRunDiff(cmpPassRun.DiffSHA256)
	_ = st.Close()
	if err != nil || !ok || !strings.Contains(string(diffBytes), "ok-clean") {
		t.Fatalf("expected compare run diff stored in run_diffs: ok=%t err=%v", ok, err)
	}
}
