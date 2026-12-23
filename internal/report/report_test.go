package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
)

func TestDisclosureStrictNonLeakage(t *testing.T) {
	const secretStdout = "SECRET_STDOUT_MARKER_Z9Q8W7"
	const secretStderr = "SECRET_STDERR_MARKER_M4N5B6"
	const secretArg = "--secret-flag-val-K3L2"

	raw := Verdict{
		SchemaVersion:  1,
		Status:         VerdictFail,
		Stage:          "final",
		ContractName:   "non-leak-test",
		ContractSHA256: "abcdef1234567890",
		BaseRef:        "main",
		BaseSHA:        "1234567890abcdef",
		Disclosure:     contract.DisclosureFull,
		Gates: []gates.Result{
			{
				Name:   contract.GateScope,
				Status: gates.StatusPass,
			},
			{
				Name:    contract.GateHeldOut,
				Status:  gates.StatusFail,
				Summary: "1/1 held-out command(s) failed",
				Findings: []gates.Finding{
					{
						RuleID:  "held-out-secret-suite",
						Message: "command failed with " + secretStderr,
					},
				},
				Commands: []gates.CommandOutcome{
					{
						ID:       "held-out-secret-suite",
						Cmd:      []string{"go", "test", secretArg},
						Status:   gates.StatusFail,
						ExitCode: 1,
						Stdout:   "FAIL: " + secretStdout,
						Stderr:   "ERR: " + secretStderr,
					},
				},
			},
		},
	}

	// Verify opaque and summary never leak stdout, stderr, or command args in human OR JSON.
	for _, disc := range []string{contract.DisclosureOpaque, contract.DisclosureSummary} {
		filtered := ApplyDisclosure(raw, disc)
		human := FormatHuman(filtered)
		jsonBytes, err := FormatJSON(filtered)
		if err != nil {
			t.Fatalf("FormatJSON(%s): %v", disc, err)
		}
		jsonStr := string(jsonBytes)

		for _, secret := range []string{secretStdout, secretStderr, secretArg} {
			if strings.Contains(human, secret) {
				t.Errorf("disclosure=%s human output leaked %q:\n%s", disc, secret, human)
			}
			if strings.Contains(jsonStr, secret) {
				t.Errorf("disclosure=%s json output leaked %q:\n%s", disc, secret, jsonStr)
			}
		}

		// Opaque must also hide command ID.
		if disc == contract.DisclosureOpaque {
			if strings.Contains(human, "held-out-secret-suite") || strings.Contains(jsonStr, "held-out-secret-suite") {
				t.Errorf("disclosure=opaque leaked command ID:\nhuman=%s\njson=%s", human, jsonStr)
			}
		}
	}

	// Verify full disclosure retains stdout and stderr.
	full := ApplyDisclosure(raw, contract.DisclosureFull)
	fullJSON, err := FormatJSON(full)
	if err != nil {
		t.Fatal(err)
	}
	fullHuman := FormatHuman(full)
	for _, marker := range []string{secretStdout, secretStderr} {
		if !strings.Contains(string(fullJSON), marker) {
			t.Errorf("disclosure=full JSON missing %q", marker)
		}
		if !strings.Contains(fullHuman, marker) {
			t.Errorf("disclosure=full human missing %q", marker)
		}
	}

	// Verify audit log records full unfiltered verdict with 0600 permissions.
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := AppendAuditLog(auditPath, raw); err != nil {
		t.Fatalf("AppendAuditLog: %v", err)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{secretStdout, secretStderr, secretArg} {
		if !strings.Contains(string(auditBytes), marker) {
			t.Errorf("audit log missing %q", marker)
		}
	}
	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected audit log mode 0600, got %o", info.Mode().Perm())
	}
}

func TestSummaryOmitsCommandsAndSetsRedactedAndPassOmitsOutput(t *testing.T) {
	rawDiff := []byte("diff --git a/x.go b/x.go\n")
	raw := Verdict{
		SchemaVersion:  1,
		Status:         VerdictFail,
		Stage:          "final",
		ContractName:   "hardening-test",
		ContractSHA256: "abc123",
		BaseRef:        "main",
		BaseSHA:        "def456",
		DiffSHA256:     DiffSHA256(rawDiff),
		DurationMS:     42,
		Disclosure:     contract.DisclosureFull,
		Gates: []gates.Result{
			{
				Name:   contract.GateFrozen,
				Status: gates.StatusPass,
				Commands: []gates.CommandOutcome{
					{
						ID:              "unit-pass",
						Cmd:             []string{"go", "test", "./..."},
						Status:          gates.StatusPass,
						ExitCode:        0,
						Stdout:          "VERBOSE_PASS_STDOUT_SHOULD_BE_OMITTED",
						Stderr:          "VERBOSE_PASS_STDERR_SHOULD_BE_OMITTED",
						StdoutTruncated: true,
					},
				},
			},
			{
				Name:   contract.GateHeldOut,
				Status: gates.StatusFail,
				Findings: []gates.Finding{
					{RuleID: "secret-suite", Message: "failed with SECRET_RAW_DETAIL"},
				},
				Commands: []gates.CommandOutcome{
					{
						ID:              "secret-suite",
						Cmd:             []string{"go", "test", "./heldout/..."},
						Status:          gates.StatusFail,
						ExitCode:        17,
						Stdout:          "SECRET_OUT",
						Stderr:          "SECRET_ERR",
						StderrTruncated: true,
					},
				},
			},
		},
	}

	// 1. Summary disclosure on stdout JSON.
	sumVerdict := ApplyDisclosure(raw, contract.DisclosureSummary)
	sumBytes, err := FormatJSON(sumVerdict)
	if err != nil {
		t.Fatalf("FormatJSON(summary): %v", err)
	}
	sumStr := string(sumBytes)

	if !strings.Contains(sumStr, `"diff_sha256": "`+DiffSHA256(rawDiff)+`"`) {
		t.Errorf("summary JSON missing diff_sha256:\n%s", sumStr)
	}
	if !strings.Contains(sumStr, `"duration_ms": 42`) {
		t.Errorf("summary JSON missing root duration_ms:\n%s", sumStr)
	}
	// PASS command must omit stdout/stderr in public JSON, while keeping stdout_truncated flag.
	if strings.Contains(sumStr, "VERBOSE_PASS_STDOUT_SHOULD_BE_OMITTED") || strings.Contains(sumStr, "VERBOSE_PASS_STDERR_SHOULD_BE_OMITTED") {
		t.Errorf("public JSON did not omit stdout/stderr on PASS command:\n%s", sumStr)
	}
	if !strings.Contains(sumStr, `"stdout_truncated": true`) {
		t.Errorf("public JSON missing stdout_truncated flag:\n%s", sumStr)
	}

	// Inspect held_out gate in summary JSON specifically.
	heldOutSum := sumVerdict.Gates[1]
	if !heldOutSum.Redacted {
		t.Fatalf("expected held_out.Redacted=true in summary mode")
	}
	if len(heldOutSum.Commands) != 0 {
		t.Fatalf("expected held_out.Commands to be omitted in summary mode, got %+v", heldOutSum.Commands)
	}
	if len(heldOutSum.Findings) != 1 || heldOutSum.Findings[0].RuleID != "secret-suite" {
		t.Fatalf("expected sanitized finding in summary mode, got %+v", heldOutSum.Findings)
	}
	if strings.Contains(heldOutSum.Findings[0].Message, "SECRET_RAW_DETAIL") {
		t.Fatalf("summary finding leaked raw detail: %q", heldOutSum.Findings[0].Message)
	}
	// Ensure held_out JSON block has redacted:true and no commands or exit_code 17.
	heldOutBytes, err := FormatJSON(Verdict{Gates: []gates.Result{heldOutSum}})
	if err != nil {
		t.Fatal(err)
	}
	heldOutJSON := string(heldOutBytes)
	if !strings.Contains(heldOutJSON, `"redacted": true`) {
		t.Errorf("held_out summary JSON missing redacted:true:\n%s", heldOutJSON)
	}
	if strings.Contains(heldOutJSON, `"commands"`) || strings.Contains(heldOutJSON, `"exit_code"`) {
		t.Errorf("held_out summary JSON must omit commands and exit_code:\n%s", heldOutJSON)
	}

	// 2. Opaque disclosure: redacted:true, zero commands, zero findings, zero leakage.
	opaqueVerdict := ApplyDisclosure(raw, contract.DisclosureOpaque)
	heldOutOpaque := opaqueVerdict.Gates[1]
	if !heldOutOpaque.Redacted || len(heldOutOpaque.Commands) != 0 || len(heldOutOpaque.Findings) != 0 {
		t.Fatalf("unexpected opaque held_out gate: %+v", heldOutOpaque)
	}

	// 3. Audit log retains full unfiltered verdict including PASS command stdout and held_out exit_code/stdout/stderr.
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := AppendAuditLog(auditPath, raw); err != nil {
		t.Fatalf("AppendAuditLog: %v", err)
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditStr := string(auditData)
	for _, want := range []string{"VERBOSE_PASS_STDOUT_SHOULD_BE_OMITTED", "SECRET_OUT", "SECRET_ERR", `"exit_code":17`, `"stderr_truncated":true`} {
		if !strings.Contains(auditStr, want) {
			t.Errorf("audit log missing %q:\n%s", want, auditStr)
		}
	}
}
