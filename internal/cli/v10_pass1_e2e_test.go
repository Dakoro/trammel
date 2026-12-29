package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/attest"
	"github.com/dakoro/trammel/internal/cli"
	"github.com/dakoro/trammel/internal/compare"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/promote"
	"github.com/dakoro/trammel/internal/store"
	_ "modernc.org/sqlite"
)

func TestV10Pass1AttestKeygenPromoteReceiptVerifyE2E(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t, map[string]string{"app.txt": "hello\n"})
	baseSHA, err := gitwt.ResolveRef(ctx, repoDir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	hostDir := t.TempDir()
	heldOutDir := filepath.Join(hostDir, "held_out")
	if err := os.MkdirAll(heldOutDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(heldOutDir, "check.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostDir, "trammel.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "attest-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = ".ho"
disclosure = "summary"
redact_rule_ids = true

[[gates.held_out.commands]]
id = "secret-held-out-rule"
cmd = ["sh", ".ho/check.sh"]
timeout = "10s"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Keygen rejects paths inside repo (direct and dangling symlink), returning JSON ERROR on --format json.
	{
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"keygen",
			"--out-private", filepath.Join(repoDir, "priv.pem"),
			"--out-public", filepath.Join(hostDir, "pub.pem"),
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitError || errBuf.Len() != 0 || !strings.Contains(out.String(), `"status": "ERROR"`) {
			t.Fatalf("expected fail-closed JSON ERROR for keygen inside repo: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}

		dangling := filepath.Join(hostDir, "dangling.pem")
		if err := os.Symlink(filepath.Join(repoDir, "inside.pem"), dangling); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		code = cli.Run(ctx, []string{
			"keygen",
			"--out-private", dangling,
			"--out-public", filepath.Join(hostDir, "pub2.pem"),
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitError || errBuf.Len() != 0 {
			t.Fatalf("expected fail-closed JSON ERROR for dangling symlink keygen: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}

	// 2. Generate valid Ed25519 key pair on host.
	privPath := filepath.Join(hostDir, "trammel.pem")
	pubPath := filepath.Join(hostDir, "trammel.pub.pem")
	{
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"keygen",
			"--out-private", privPath,
			"--out-public", pubPath,
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitPass || errBuf.Len() != 0 {
			t.Fatalf("keygen failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var kp attest.KeyPairResult
		if err := json.Unmarshal(out.Bytes(), &kp); err != nil || kp.Status != "GENERATED" || len(kp.KeyID) != 16 {
			t.Fatalf("unexpected keygen json: %s err=%v", out.String(), err)
		}
	}

	diffPath := filepath.Join(hostDir, "good.patch")
	if err := os.WriteFile(diffPath, []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-hello\n+hello-signed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(hostDir, "host.db")
	receiptPath := filepath.Join(hostDir, "promo.intoto.json")

	// Seed baseline_cache in DB so canary_verified_at is populated in receipt predicate.
	{
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		// Load contract sha via inspect.
		var iOut, iErr bytes.Buffer
		if code := cli.Run(ctx, []string{"inspect", "--contract", contractPath, "--format", "json"}, nil, &iOut, &iErr); code != cli.ExitPass {
			t.Fatalf("inspect failed: %d %s", code, iErr.String())
		}
		var iv struct {
			ContractSHA256 string `json:"contract_sha256"`
		}
		_ = json.Unmarshal(iOut.Bytes(), &iv)
		if err := st.PutBaseline(iv.ContractSHA256, baseSHA, "PASS", 42); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
	}

	// 3. Reject --sign-key on --mode apply and --dry-run and when --receipt-out inside repo.
	for name, extraArgs := range map[string][]string{
		"mode_apply":       {"--mode", "apply", "--sign-key", privPath, "--receipt-out", receiptPath},
		"dry_run":          {"--mode", "commit", "--dry-run", "--sign-key", privPath, "--receipt-out", receiptPath},
		"missing_out":      {"--mode", "commit", "--sign-key", privPath},
		"receipt_in_repo":  {"--mode", "commit", "--sign-key", privPath, "--receipt-out", filepath.Join(repoDir, "r.json")},
	} {
		t.Run("reject_"+name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			args := append([]string{"promote", "--contract", contractPath, "--diff", diffPath, "--db", dbPath, "--format", "json"}, extraArgs...)
			code := cli.Run(ctx, args, nil, &out, &errBuf)
			if code != cli.ExitError || errBuf.Len() != 0 {
				t.Fatalf("%s expected exit 2 JSON error, got code=%d out=%s err=%s", name, code, out.String(), errBuf.String())
			}
		})
	}

	// 4. Promote --mode commit with Ed25519 DSSE signing + economic provenance.
	var promoRes promote.Result
	{
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"promote",
			"--contract", contractPath,
			"--diff", diffPath,
			"--db", dbPath,
			"--mode", "commit",
			"--sign-key", privPath,
			"--receipt-out", receiptPath,
			"--model", "claude-opus",
			"--harness", "agy",
			"--harness-version", "2.0.0",
			"--tokens-in", "1500",
			"--tokens-out", "400",
			"--cost-usd", "0.085",
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitPass || errBuf.Len() != 0 {
			t.Fatalf("promote failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if err := json.Unmarshal(out.Bytes(), &promoRes); err != nil {
			t.Fatalf("unmarshal promote result: %v\n%s", err, out.String())
		}
		if promoRes.Status != promote.StatusPromoted || promoRes.ReceiptPath == "" || promoRes.NewSHA == "" {
			t.Fatalf("unexpected promote result: %+v", promoRes)
		}
	}

	// Verify receipt has zero held_out leakage and verifies cleanly via `trammel receipt verify`.
	rawReceipt, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawReceipt), "secret-held-out-rule") || strings.Contains(string(rawReceipt), "check.sh") {
		t.Fatalf("receipt leaked held_out details!")
	}
	{
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"receipt", "verify",
			"--receipt", receiptPath,
			"--pub-key", pubPath,
			"--repo", repoDir,
			"--expect-commit", promoRes.NewSHA,
			"--expect-contract-sha", promoRes.ContractSHA256,
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitPass || errBuf.Len() != 0 {
			t.Fatalf("receipt verify failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var vr attest.VerifyResult
		if err := json.Unmarshal(out.Bytes(), &vr); err != nil {
			t.Fatal(err)
		}
		if vr.Status != attest.StatusValid || !vr.RepoVerified || vr.Predicate == nil || vr.Predicate.CanaryVerifiedAt == "" {
			t.Fatalf("unexpected verify result: %+v", vr)
		}
	}

	// Tamper 1 byte of the receipt on disk -> `trammel receipt verify` returns exit 1 (INVALID).
	{
		var env attest.DSSEEnvelope
		if err := json.Unmarshal(rawReceipt, &env); err != nil {
			t.Fatal(err)
		}
		// Flip 1 character in signature base64.
		sig := []byte(env.Signatures[0].Sig)
		if sig[0] == 'A' {
			sig[0] = 'B'
		} else {
			sig[0] = 'A'
		}
		env.Signatures[0].Sig = string(sig)
		tampered, _ := json.MarshalIndent(env, "", "  ")
		tamperedPath := filepath.Join(hostDir, "tampered.intoto.json")
		if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"receipt", "verify",
			"--receipt", tamperedPath,
			"--pub-key", pubPath,
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitFail || errBuf.Len() != 0 || !strings.Contains(out.String(), `"status": "INVALID"`) {
			t.Fatalf("expected exit 1 INVALID on tampered receipt, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}
}

func TestV10Pass1MigrationV4ToV5CompareReplicatesAndSARIFE2E(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t, map[string]string{"app.txt": "hello\n"})
	hostDir := t.TempDir()

	// 1. Seed a legacy v4 SQLite DB (without v5 runs columns) and verify migration v4->v5 preserves rows
	//    while OpenReadOnly works cleanly on both pre-migration v4 and post-migration v5.
	dbPath := filepath.Join(hostDir, "mig.db")
	{
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		stmts := []string{
			`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);`,
			`INSERT INTO schema_migrations VALUES (1,'2026-01-01T00:00:00Z'),(2,'2026-01-01T00:00:00Z'),(3,'2026-01-01T00:00:00Z'),(4,'2026-01-01T00:00:00Z');`,
			`CREATE TABLE runs (id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, command TEXT NOT NULL, contract_name TEXT NOT NULL, contract_sha256 TEXT NOT NULL, base_ref TEXT NOT NULL, base_sha TEXT NOT NULL, diff_sha256 TEXT NOT NULL, stage TEXT NOT NULL, disclosure TEXT NOT NULL, status TEXT NOT NULL, duration_ms INTEGER NOT NULL, files_changed INTEGER NOT NULL, lines_added INTEGER NOT NULL, lines_deleted INTEGER NOT NULL, net_loc INTEGER NOT NULL, model TEXT NOT NULL DEFAULT '', harness TEXT NOT NULL DEFAULT '', task_id TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '', metrics_json TEXT NOT NULL DEFAULT '', verdict_json TEXT NOT NULL, redacted_verdict_json TEXT NOT NULL);`,
			`INSERT INTO runs VALUES ('legacy-1','2026-01-01T00:00:00Z','verify','demo','csha','main','bsha','dsha','final','summary','PASS',42,1,1,0,1,'m0','h0','T0','legacy','','{}','{}');`,
		}
		for _, s := range stmts {
			if _, err := rawDB.Exec(s); err != nil {
				t.Fatalf("seed v4: %v", err)
			}
		}
		_ = rawDB.Close()

		// OpenReadOnly on v4 DB must succeed without migrating.
		roV4, err := store.OpenReadOnly(dbPath)
		if err != nil {
			t.Fatalf("OpenReadOnly on v4 DB: %v", err)
		}
		if v, err := roV4.SchemaVersion(); err != nil || v != 4 {
			t.Fatalf("expected v4 schema under OpenReadOnly, got v=%d err=%v", v, err)
		}
		if rec, found, err := roV4.GetRun("legacy-1"); err != nil || !found || rec.Model != "m0" {
			t.Fatalf("GetRun on v4 read-only DB failed: found=%t rec=%+v err=%v", found, rec, err)
		}
		_ = roV4.Close()

		// Open RW migrates v4 -> v5 preserving legacy-1.
		rw, err := store.Open(dbPath)
		if err != nil {
			t.Fatalf("Open v4->v5 migration: %v", err)
		}
		if v, err := rw.SchemaVersion(); err != nil || v != 5 {
			t.Fatalf("expected migrated schema v5, got %d err=%v", v, err)
		}
		if rec, found, err := rw.GetRun("legacy-1"); err != nil || !found || rec.Model != "m0" || rec.TokensIn != 0 {
			t.Fatalf("legacy-1 lost or corrupted during v4->v5 migration: found=%t rec=%+v err=%v", found, rec, err)
		}
		_ = rw.Close()
	}

	// 2. Compare v2 with --replicates 2, economic provenance, and --from-db --group-by-candidate.
	contractPath := filepath.Join(hostDir, "cmp.toml")
	if err := os.WriteFile(contractPath, []byte(`
schema_version = 1
name = "cmp-v2"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	pGood := filepath.Join(hostDir, "good.patch")
	if err := os.WriteFile(pGood, []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-hello\n+hello-v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmpDB := filepath.Join(hostDir, "cmp.db")
	{
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"compare",
			"--contract", contractPath,
			"--db", cmpDB,
			"--task-id", "REP-1",
			"--replicates", "2",
			"--candidate", "label=alpha,model=m1,harness=pi,harness_version=1.5,tokens_in=800,tokens_out=200,cost_usd=0.04,diff=" + pGood,
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitPass || errBuf.Len() != 0 {
			t.Fatalf("compare --replicates 2 failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var rep compare.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Replicates != 2 || len(rep.Entries) != 2 || len(rep.Candidates) != 1 {
			t.Fatalf("unexpected replicate report: reps=%d entries=%d cands=%d", rep.Replicates, len(rep.Entries), len(rep.Candidates))
		}
		c0 := rep.Candidates[0]
		if c0.RunsCount != 2 || c0.PassCount != 2 || c0.TotalTokensIn != 1600 || c0.TotalTokensOut != 400 || c0.CostPerPassUSD == nil {
			t.Fatalf("unexpected candidate summary: %+v", c0)
		}

		// Replay via --from-db --group-by-candidate.
		out.Reset()
		errBuf.Reset()
		code = cli.Run(ctx, []string{
			"compare", "--from-db",
			"--contract", contractPath,
			"--db", cmpDB,
			"--task-id", "REP-1",
			"--group-by-candidate",
			"--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitPass || errBuf.Len() != 0 {
			t.Fatalf("compare --from-db --group-by-candidate failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var repDB compare.Report
		if err := json.Unmarshal(out.Bytes(), &repDB); err != nil {
			t.Fatal(err)
		}
		if len(repDB.Candidates) != 1 || repDB.Candidates[0].TotalTokensIn != 1600 || repDB.Candidates[0].HarnessVersion != "1.5" {
			t.Fatalf("unexpected from-db grouped candidates: %+v", repDB.Candidates)
		}
	}

	// 3. SARIF E2E via `trammel verify`: malformed SARIF -> exit 2 JSON ERROR (silent stderr);
	//    blocking error -> exit 1 + dead-end recorded; advisory error -> exit 0 + zero dead-end.
	sarifBadContract := filepath.Join(hostDir, "sarif-bad.toml")
	if err := os.WriteFile(sarifBadContract, []byte(`
schema_version = 1
name = "sarif-bad-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[[gates.static.commands]]
id = "broken-sarif"
cmd = ["sh", "-c", "printf 'not-json'"]
output_format = "sarif"
timeout = "10s"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"verify", "--contract", sarifBadContract, "--diff", pGood, "--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitError || errBuf.Len() != 0 || !strings.Contains(out.String(), `"status": "ERROR"`) {
			t.Fatalf("expected exit 2 JSON ERROR on malformed SARIF, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}

	sarifAdvContract := filepath.Join(hostDir, "sarif-adv.toml")
	sarifErrFile := filepath.Join(hostDir, "adv.sarif.json")
	sarifErrJSON := `{"version":"2.1.0","runs":[{"results":[{"ruleId":"ADV-1","level":"error","message":{"text":"advisory err"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.txt"},"region":{"startLine":1}}}]}]}]}`
	if err := os.WriteFile(sarifErrFile, []byte(sarifErrJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sarifAdvContract, []byte(`
schema_version = 1
name = "sarif-adv-e2e"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["app.txt"]

[[gates.static.commands]]
id = "adv-sarif"
cmd = ["cat", "`+filepath.ToSlash(sarifErrFile)+`"]
severity = "advisory"
output_format = "sarif"
timeout = "10s"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sarifDB := filepath.Join(hostDir, "sarif.db")
	{
		var out, errBuf bytes.Buffer
		code := cli.Run(ctx, []string{
			"verify", "--contract", sarifAdvContract, "--diff", pGood, "--db", sarifDB, "--format", "json",
		}, nil, &out, &errBuf)
		if code != cli.ExitPass || errBuf.Len() != 0 {
			t.Fatalf("expected PASS on advisory SARIF, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		st, err := store.OpenReadOnly(sarifDB)
		if err != nil {
			t.Fatal(err)
		}
		des, err := st.ListDeadEnds(store.DeadEndFilter{})
		_ = st.Close()
		if err != nil || len(des) != 0 {
			t.Fatalf("expected 0 dead-ends for advisory SARIF, got %d err=%v", len(des), err)
		}
	}
}
