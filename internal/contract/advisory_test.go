package contract_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
)

func TestStaticSeverityValidationAndSHA256Compatibility(t *testing.T) {
	repoDir := t.TempDir()
	hostDir := t.TempDir()

	baseTOML := `
schema_version = 1
name = "severity-demo"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "main"

[scope]
allow_write = ["**"]

[[gates.static.regex]]
id = "r1"
applies_to = ["**/*.go"]
forbid = "TODO"
reason = "avoid TODOs"

[[gates.static.commands]]
id = "c1"
cmd = ["true"]
timeout = "10s"
`
	basePath := filepath.Join(hostDir, "base.toml")
	if err := os.WriteFile(basePath, []byte(baseTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	baseContract, err := contract.Load(basePath, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("load base contract: %v", err)
	}

	// Verify go-demo exact SHA-256 parity (regression anchor).
	goDemoContract, err := contract.Load(filepath.Join("..", "..", "examples", "go-demo", "trammel.toml"), contract.LoadOptions{})
	if err != nil {
		t.Fatalf("load go-demo contract: %v", err)
	}
	const wantGoDemoSHA = "aa49907288b87d3f4583fc2cfc93c9f04f9cd29d4e897b43b0d6a24d874ed7e7"
	if goDemoContract.SHA256 != wantGoDemoSHA {
		t.Fatalf("examples/go-demo contract_sha256 drifted: got %s, want %s", goDemoContract.SHA256, wantGoDemoSHA)
	}

	// Explicit blocking and advisory severities must load cleanly and alter contract_sha256.
	advTOML := `
schema_version = 1
name = "severity-demo"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "main"

[scope]
allow_write = ["**"]

[[gates.static.regex]]
id = "r1"
applies_to = ["**/*.go"]
forbid = "TODO"
reason = "avoid TODOs"
severity = "advisory"

[[gates.static.commands]]
id = "c1"
cmd = ["true"]
timeout = "10s"
severity = "blocking"
`
	advPath := filepath.Join(hostDir, "advisory.toml")
	if err := os.WriteFile(advPath, []byte(advTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	advContract, err := contract.Load(advPath, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("load advisory contract: %v", err)
	}
	if advContract.SHA256 == baseContract.SHA256 {
		t.Fatalf("expected adding severity=\"advisory\" to change contract_sha256 (both %s)", advContract.SHA256)
	}

	// Inspect must expose severity="advisory" and omit severity when unset.
	baseJSON, err := json.Marshal(baseContract.Inspect())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(baseJSON), `"severity"`) {
		t.Fatalf("expected omitted severity in inspect JSON when unset, got %s", string(baseJSON))
	}
	advInspect := advContract.Inspect()
	advJSON, err := json.Marshal(advInspect)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(advJSON), `"severity":"advisory"`) {
		t.Fatalf("expected severity=advisory in inspect JSON, got %s", string(advJSON))
	}
	human := advInspect.FormatHuman()
	if !strings.Contains(human, "severity=advisory") || !strings.Contains(human, "severity=blocking") {
		t.Fatalf("expected severity labels in FormatHuman:\n%s", human)
	}

	// Invalid severity on regex -> rejected.
	badRegexPath := filepath.Join(hostDir, "bad_regex.toml")
	if err := os.WriteFile(badRegexPath, []byte(strings.Replace(advTOML, `severity = "advisory"`, `severity = "warn"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := contract.Load(badRegexPath, contract.LoadOptions{}); err == nil || !strings.Contains(err.Error(), "severity") {
		t.Fatalf("expected invalid regex severity error, got %v", err)
	}

	// Invalid severity on static command -> rejected.
	badCmdPath := filepath.Join(hostDir, "bad_cmd.toml")
	if err := os.WriteFile(badCmdPath, []byte(strings.Replace(advTOML, `severity = "blocking"`, `severity = "soft"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := contract.Load(badCmdPath, contract.LoadOptions{}); err == nil || !strings.Contains(err.Error(), "severity") {
		t.Fatalf("expected invalid static command severity error, got %v", err)
	}

	// Severity on gates.frozen must be rejected (unknown key, advisory only on gates.static).
	badFrozenPath := filepath.Join(hostDir, "bad_frozen.toml")
	if err := os.WriteFile(badFrozenPath, []byte(baseTOML+`
[[gates.frozen]]
id = "f1"
cmd = ["true"]
severity = "advisory"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := contract.Load(badFrozenPath, contract.LoadOptions{}); err == nil {
		t.Fatalf("expected severity on gates.frozen to be rejected")
	}
}
