package contract_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/cli"
	"github.com/dakoro/trammel/internal/contract"
)

func TestInspectCommandRedactsHeldOutCanaryRuleID(t *testing.T) {
	const secretRuleID = "secret-held-out-id"

	base := t.TempDir()
	repoDir := filepath.Join(base, "repo")
	heldOutDir := filepath.Join(base, "held-out")
	for _, dir := range []string{repoDir, heldOutDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	contractPath := filepath.Join(base, "trammel.toml")
	body := `
schema_version = 1
name = "public-canary-redaction"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "HEAD"

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = ".held-out"
disclosure = "summary"

[[gates.held_out.commands]]
id = "held-out-runner"
cmd = ["true"]

[[canaries]]
name = "ordinary-scope-canary"
expect_gate_fail = "scope"
expect_rule_id = "scope.deny_write"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "scope"

[[canaries]]
name = "sensitive-held-out-canary"
expect_gate_fail = "held_out"
expect_rule_id = "` + secretRuleID + `"

[canaries.mutation]
kind = "append_file"
path = "app.txt"
content = "held-out"
`
	if err := os.WriteFile(contractPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := contract.Load(contractPath, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("contract.Load: %v", err)
	}
	originalSHA := c.SHA256
	view := c.Inspect()
	if c.SHA256 != originalSHA {
		t.Fatalf("Inspect changed contract_sha256: got %s, want %s", c.SHA256, originalSHA)
	}
	if len(c.Canaries) != 2 || c.Canaries[1].ExpectRuleID != secretRuleID {
		t.Fatalf("Inspect mutated canonical canary data: %+v", c.Canaries)
	}
	if len(view.Canaries) != 2 || view.Canaries[1].ExpectRuleID != "" {
		t.Fatalf("public view exposes held-out rule ID: %+v", view.Canaries)
	}
	if view.Canaries[0].ExpectRuleID != "scope.deny_write" {
		t.Fatalf("non-held-out rule ID must remain public: %+v", view.Canaries[0])
	}

	human := view.FormatHuman()
	if strings.Contains(human, secretRuleID) {
		t.Fatalf("human inspect leaked held-out rule ID:\n%s", human)
	}
	if !strings.Contains(human, "sensitive-held-out-canary -> expect held_out (rule redacted)") {
		t.Fatalf("human inspect missing explicit redaction marker:\n%s", human)
	}

	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), []string{
		"inspect", "--contract", contractPath, "--format", "json",
	}, nil, &stdout, &stderr)
	if code != cli.ExitPass {
		t.Fatalf("inspect --format json returned %d (stderr=%s)", code, stderr.String())
	}
	if strings.Contains(stdout.String(), secretRuleID) {
		t.Fatalf("inspect --format json leaked held-out rule ID:\n%s", stdout.String())
	}
	var fromCLI contract.PublicInspection
	if err := json.Unmarshal(stdout.Bytes(), &fromCLI); err != nil {
		t.Fatalf("unmarshal inspect JSON: %v", err)
	}
	if len(fromCLI.Canaries) != 2 || fromCLI.Canaries[1].ExpectRuleID != "" {
		t.Fatalf("CLI JSON exposes held-out rule ID: %+v", fromCLI.Canaries)
	}
}
