package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/report"
)

func TestJSONGuaranteedOnExit2BeforeContractLoad(t *testing.T) {
	missingContract := filepath.Join(t.TempDir(), "does-not-exist.toml")

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "verify missing contract",
			args: []string{"verify", "--contract", missingContract, "--diff", "-", "--format", "json"},
		},
		{
			name: "verify missing --diff flag",
			args: []string{"verify", "--contract", missingContract, "--format=json"},
		},
		{
			name: "verify unknown flag",
			args: []string{"verify", "--format", "json", "--no-such-flag"},
		},
		{
			name: "canary missing contract",
			args: []string{"canary", "--contract", missingContract, "--format", "json"},
		},
		{
			name: "inspect missing contract",
			args: []string{"inspect", "--contract", missingContract, "--format", "json"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != ExitError {
				t.Fatalf("expected ExitError(2), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
			}
			var payload struct {
				SchemaVersion int    `json:"schema_version"`
				Status        string `json:"status"`
				Error         string `json:"error"`
				Timestamp     string `json:"timestamp"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
				t.Fatalf("stdout is not valid JSON: %v\nraw stdout=%q\nstderr=%q", err, stdout.String(), stderr.String())
			}
			if payload.SchemaVersion != contract.SchemaVersion1 {
				t.Errorf("expected schema_version=1, got %d", payload.SchemaVersion)
			}
			if payload.Status != "ERROR" {
				t.Errorf("expected status=ERROR, got %q", payload.Status)
			}
			if strings.TrimSpace(payload.Error) == "" {
				t.Errorf("expected non-empty error field")
			}
			if _, err := time.Parse(time.RFC3339, payload.Timestamp); err != nil {
				t.Errorf("expected valid RFC3339 timestamp, got %q (%v)", payload.Timestamp, err)
			}
		})
	}
}

func TestVerifyJSONRootFieldsPassOmissionAndSummaryRedaction(t *testing.T) {
	repo := initMiniRepo(t)
	hostBase := t.TempDir()
	heldOutDir := filepath.Join(hostBase, "vault")
	if err := os.MkdirAll(heldOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(heldOutDir, "fail.sh"), []byte("#!/bin/sh\necho 'HELD_OUT_FAIL_SECRET_42'\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(hostBase, "trammel.toml")
	body := `
schema_version = 1
name = "hardening-e2e"
repo = "` + filepath.ToSlash(repo) + `"
base_ref = "main"

[scope]
allow_write = ["**"]

[[gates.frozen]]
id = "noisy-pass"
cmd = ["sh", "-c", "printf '%s_%s\n' NOISY PASS_OUTPUT_OMITTED; printf '%s_%s\n' NOISY PASS_STDERR_OMITTED >&2"]
timeout = "10s"

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = "eval_mount"
disclosure = "summary"

[[gates.held_out.commands]]
id = "secret-eval"
cmd = ["sh", "eval_mount/fail.sh"]
timeout = "10s"
`
	if err := os.WriteFile(contractPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	auditLog := filepath.Join(hostBase, "audit.jsonl")
	rawDiff := `diff --git a/app.txt b/app.txt
--- a/app.txt
+++ b/app.txt
@@ -1 +1,2 @@
 ok
+more
`
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{
		"verify",
		"--contract", contractPath,
		"--diff", "-",
		"--stage", "final",
		"--disclosure", "summary",
		"--format", "json",
		"--audit-log", auditLog,
	}, strings.NewReader(rawDiff), &stdout, &stderr)
	if code != ExitFail {
		t.Fatalf("expected ExitFail(1), got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}

	// Parse raw JSON map to verify exact field presence/omission.
	var rawMap map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &rawMap); err != nil {
		t.Fatalf("unmarshal stdout json: %v\n%s", err, stdout.String())
	}
	if gotHash, _ := rawMap["diff_sha256"].(string); gotHash != report.DiffSHA256([]byte(rawDiff)) {
		t.Fatalf("diff_sha256 = %q, want %q", gotHash, report.DiffSHA256([]byte(rawDiff)))
	}
	if _, ok := rawMap["duration_ms"]; !ok {
		t.Fatalf("missing root duration_ms in verdict JSON:\n%s", stdout.String())
	}

	// PASS command (frozen/noisy-pass) must NOT include stdout/stderr in public stdout JSON.
	if strings.Contains(stdout.String(), "NOISY_PASS_OUTPUT_OMITTED") || strings.Contains(stdout.String(), "NOISY_PASS_STDERR_OMITTED") {
		t.Fatalf("public JSON leaked PASS command stdout/stderr:\n%s", stdout.String())
	}
	// held_out secret must NOT appear in stdout JSON.
	if strings.Contains(stdout.String(), "HELD_OUT_FAIL_SECRET_42") {
		t.Fatalf("public JSON leaked held_out stdout:\n%s", stdout.String())
	}

	// Verify frozen PASS command omits stdout/stderr keys and held_out gate has redacted:true and no commands/exit_code.
	gatesSlice, ok := rawMap["gates"].([]any)
	if !ok {
		t.Fatalf("gates not an array")
	}
	foundFrozen := false
	foundHeldOut := false
	for _, gAny := range gatesSlice {
		gm := gAny.(map[string]any)
		switch gm["name"] {
		case "frozen":
			foundFrozen = true
			cmds := gm["commands"].([]any)
			cmd0 := cmds[0].(map[string]any)
			if _, hasOut := cmd0["stdout"]; hasOut {
				t.Errorf("expected frozen PASS command to omit stdout key: %+v", cmd0)
			}
			if _, hasErr := cmd0["stderr"]; hasErr {
				t.Errorf("expected frozen PASS command to omit stderr key: %+v", cmd0)
			}
		case "held_out":
			foundHeldOut = true
			if red, _ := gm["redacted"].(bool); !red {
				t.Errorf("expected held_out.redacted=true in summary JSON: %+v", gm)
			}
			if _, hasCmds := gm["commands"]; hasCmds {
				t.Errorf("expected held_out.commands to be omitted in summary JSON: %+v", gm)
			}
		}
	}
	if !foundFrozen || !foundHeldOut {
		t.Fatalf("expected both frozen and held_out gates in verdict JSON")
	}

	// Verify --audit-log still records FULL unfiltered output (both PASS stdout/stderr and held_out exit_code + stdout).
	auditBytes, err := os.ReadFile(auditLog)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditStr := string(auditBytes)
	for _, want := range []string{"NOISY_PASS_OUTPUT_OMITTED", "NOISY_PASS_STDERR_OMITTED", "HELD_OUT_FAIL_SECRET_42", `"exit_code":7`} {
		if !strings.Contains(auditStr, want) {
			t.Errorf("audit log missing %q:\n%s", want, auditStr)
		}
	}
}
