package store_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dakoro/trammel/internal/cli"
	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/contract"
	trammelmcp "github.com/dakoro/trammel/internal/mcp"
	"github.com/dakoro/trammel/internal/store"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"
)

func TestWALConcurrencyCompareJobs4AndMCPReadOnly(t *testing.T) {
	ctx := context.Background()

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
	if err := os.WriteFile(filepath.Join(repoDir, "val.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "val.txt")
	mustGit("commit", "-m", "initial")

	hostDir := t.TempDir()
	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "wal-stress"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["val.txt"]

[[gates.static.regex]]
id = "no-bad"
applies_to = ["val.txt"]
forbid = "FORBIDDEN"
reason = "forbidden token"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := contract.Load(contractPath, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("contract.Load: %v", err)
	}

	// Pre-initialize WAL DB so MCP OpenReadOnly can attach immediately while compare writes.
	dbPath := filepath.Join(hostDir, "wal.db")
	initStore, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("init store.Open: %v", err)
	}
	if err := initStore.Close(); err != nil {
		t.Fatal(err)
	}

	// Build 8 candidate patches (4 PASS, 4 FAIL) to exercise compare --jobs 4 writes
	// into runs, run_diffs, and dead_ends.
	var candidateFlags []string
	for i := 0; i < 8; i++ {
		body := fmt.Sprintf("good-%d", i)
		if i%2 == 1 {
			body = fmt.Sprintf("FORBIDDEN-%d", i)
		}
		patchPath := filepath.Join(hostDir, fmt.Sprintf("cand-%d.patch", i))
		patch := fmt.Sprintf(`diff --git a/val.txt b/val.txt
--- a/val.txt
+++ b/val.txt
@@ -1 +1 @@
-base
+%s
`, body)
		if err := os.WriteFile(patchPath, []byte(patch), 0o644); err != nil {
			t.Fatal(err)
		}
		candidateFlags = append(candidateFlags,
			"--candidate", fmt.Sprintf("label=c%d,model=m%d,harness=h,diff=%s", i, i%2, patchPath),
		)
	}

	// Start read-only MCP server connected via in-memory transport.
	roStore, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("store.OpenReadOnly: %v", err)
	}
	defer roStore.Close()

	srv, err := trammelmcp.NewServer(trammelmcp.Config{
		Contract: c,
		Store:    roStore,
		Version:  "0.3.1",
	})
	if err != nil {
		t.Fatalf("mcp.NewServer: %v", err)
	}

	t1, t2 := sdkmcp.NewInMemoryTransports()
	srvSession, err := srv.MCPServer().Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("mcp server connect: %v", err)
	}
	defer srvSession.Close()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "wal-reader", Version: "1.0"}, nil)
	clientSession, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("mcp client connect: %v", err)
	}
	defer clientSession.Close()

	readerCtx, stopReader := context.WithCancel(ctx)
	var readOps atomic.Int64
	readerErrCh := make(chan error, 1)

	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-readerCtx.Done():
				return
			default:
			}

			// 1. trammel_inspect
			if res, err := clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      trammelmcp.ToolInspect,
				Arguments: map[string]any{},
			}); err != nil || res.IsError {
				readerErrCh <- fmt.Errorf("trammel_inspect failed: err=%v res=%+v", err, res)
				return
			}

			// 2. trammel_dead_ends_list
			if res, err := clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
				Name: trammelmcp.ToolDeadEndsList,
				Arguments: map[string]any{
					"contract_sha": c.SHA256,
					"limit":        20,
				},
			}); err != nil || res.IsError {
				readerErrCh <- fmt.Errorf("trammel_dead_ends_list failed: err=%v res=%+v", err, res)
				return
			}

			// 3. trammel_compare_summary
			if res, err := clientSession.CallTool(ctx, &sdkmcp.CallToolParams{
				Name: trammelmcp.ToolCompareSummary,
				Arguments: map[string]any{
					"contract_sha": c.SHA256,
					"task_id":      "WAL-CONTENTION",
				},
			}); err != nil || res.IsError {
				readerErrCh <- fmt.Errorf("trammel_compare_summary failed: err=%v res=%+v", err, res)
				return
			}

			readOps.Add(3)
		}
	}()

	// Run two compare --jobs 4 rounds while the MCP reader continuously queries SQLite WAL.
	for round := 0; round < 2; round++ {
		args := []string{
			"compare",
			"--contract", contractPath,
			"--db", dbPath,
			"--task-id", "WAL-CONTENTION",
			"--jobs", "4",
			"--format", "json",
		}
		args = append(args, candidateFlags...)

		var stdout, stderr bytes.Buffer
		code := cli.Run(ctx, args, nil, &stdout, &stderr)
		if code != cli.ExitPass {
			stopReader()
			readerWG.Wait()
			t.Fatalf("compare round %d failed with code=%d\nstdout:\n%s\nstderr:\n%s", round, code, stdout.String(), stderr.String())
		}
		var rep compare.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			stopReader()
			readerWG.Wait()
			t.Fatalf("compare round %d invalid json: %v", round, err)
		}
		if rep.PassCount != 4 || rep.FailCount != 4 {
			stopReader()
			readerWG.Wait()
			t.Fatalf("compare round %d expected 4 PASS / 4 FAIL, got %d / %d", round, rep.PassCount, rep.FailCount)
		}
	}

	stopReader()
	readerWG.Wait()

	select {
	case rerr := <-readerErrCh:
		t.Fatalf("MCP read-only reader encountered error during WAL contention: %v", rerr)
	default:
	}

	if ops := readOps.Load(); ops < 3 {
		t.Fatalf("expected concurrent MCP read operations during compare, got %d", ops)
	}

	// Verify final DB integrity and exact row counts.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	var integrity string
	if err := rawDB.QueryRow("PRAGMA integrity_check;").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("PRAGMA integrity_check failed: %q err=%v", integrity, err)
	}

	var runCount, diffCount, deadEndCount int
	if err := rawDB.QueryRow("SELECT COUNT(*) FROM runs WHERE task_id = 'WAL-CONTENTION'").Scan(&runCount); err != nil {
		t.Fatal(err)
	}
	if err := rawDB.QueryRow("SELECT COUNT(*) FROM run_diffs").Scan(&diffCount); err != nil {
		t.Fatal(err)
	}
	if err := rawDB.QueryRow("SELECT COUNT(*) FROM dead_ends WHERE contract_sha256 = ?", c.SHA256).Scan(&deadEndCount); err != nil {
		t.Fatal(err)
	}
	if runCount != 16 {
		t.Fatalf("expected 16 runs (2 rounds x 8 candidates), got %d", runCount)
	}
	if diffCount != 8 {
		t.Fatalf("expected 8 unique run_diffs, got %d", diffCount)
	}
	if deadEndCount != 4 {
		t.Fatalf("expected 4 unique dead_ends, got %d", deadEndCount)
	}
}
