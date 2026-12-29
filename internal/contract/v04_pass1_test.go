package contract_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/contract"
)

func TestHeldOutAntiProbingSchemaAndBackwardsCompatSHA(t *testing.T) {
	base := t.TempDir()
	repoDir := filepath.Join(base, "repo")
	heldOutDir := filepath.Join(base, "held-out")
	for _, d := range []string{repoDir, heldOutDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	writeContract := func(name, extraHeldOut string) string {
		p := filepath.Join(base, name)
		body := `
schema_version = 1
name = "v04-compat-test"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "main"

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = ".held_out"
disclosure = "summary"
` + extraHeldOut + `

[[gates.held_out.commands]]
id = "secret-suite-alpha"
cmd = ["true"]

[[gates.held_out.commands]]
id = "secret-suite-beta"
cmd = ["true"]
`
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Contract without v0.4 optional fields keeps stable SHA-256 and omits them from Inspect JSON.
	pBase := writeContract("base.toml", "")
	cBase, err := contract.Load(pBase, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("load base contract: %v", err)
	}
	if cBase.Gates.HeldOut.OnBudgetExceeded != "" {
		t.Fatalf("expected OnBudgetExceeded to stay empty for canonical SHA stability, got %q", cBase.Gates.HeldOut.OnBudgetExceeded)
	}
	if cBase.Gates.HeldOut.EffectiveOnBudgetExceeded() != contract.BudgetActionBlock {
		t.Fatalf("expected default effective budget action %q, got %q", contract.BudgetActionBlock, cBase.Gates.HeldOut.EffectiveOnBudgetExceeded())
	}
	if aliases := cBase.Gates.HeldOut.RuleAliases(); aliases != nil {
		t.Fatalf("expected nil aliases when redact_rule_ids is false, got %v", aliases)
	}

	baseInspectBytes, err := json.Marshal(cBase.Inspect())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(baseInspectBytes), "max_queries_per_task") || strings.Contains(string(baseInspectBytes), "redact_rule_ids") {
		t.Fatalf("expected optional fields omitted from inspect JSON when unset: %s", string(baseInspectBytes))
	}

	// Verify examples/go-demo/trammel.toml exact pinned SHA-256.
	demoContract, err := contract.Load(filepath.Join("..", "..", "examples", "go-demo", "trammel.toml"), contract.LoadOptions{})
	if err != nil {
		t.Fatalf("load go-demo contract: %v", err)
	}
	const wantDemoSHA = "aa49907288b87d3f4583fc2cfc93c9f04f9cd29d4e897b43b0d6a24d874ed7e7"
	if demoContract.SHA256 != wantDemoSHA {
		t.Fatalf("go-demo contract_sha256 drifted: got %s, want %s", demoContract.SHA256, wantDemoSHA)
	}

	// 2. Contract with new fields loads, changes SHA-256, exposes public flags in Inspect, and generates ho-01/ho-02.
	pFull := writeContract("full.toml", `
max_queries_per_task = 3
on_budget_exceeded = "opaque"
redact_rule_ids = true
`)
	cFull, err := contract.Load(pFull, contract.LoadOptions{})
	if err != nil {
		t.Fatalf("load full contract: %v", err)
	}
	if cFull.SHA256 == cBase.SHA256 {
		t.Fatalf("expected contract_sha256 to change when anti-probing fields are configured")
	}
	aliases := cFull.Gates.HeldOut.RuleAliases()
	if aliases["secret-suite-alpha"] != "ho-01" || aliases["secret-suite-beta"] != "ho-02" {
		t.Fatalf("unexpected deterministic rule aliases: %v", aliases)
	}
	view := cFull.Inspect()
	if view.Gates.HeldOut.MaxQueriesPerTask != 3 || !view.Gates.HeldOut.RedactRuleIDs {
		t.Fatalf("expected inspect view to expose max_queries_per_task=3 and redact_rule_ids=true, got %+v", view.Gates.HeldOut)
	}
	human := view.FormatHuman()
	if !strings.Contains(human, "max_queries_per_task=3") || !strings.Contains(human, "redact_rule_ids=true") {
		t.Fatalf("human inspect missing anti-probing summary:\n%s", human)
	}

	// 3. Fail-closed rejections.
	if _, err := contract.Load(writeContract("neg.toml", "max_queries_per_task = -1"), contract.LoadOptions{}); err == nil {
		t.Fatalf("expected negative max_queries_per_task to fail")
	}
	if _, err := contract.Load(writeContract("bad_action.toml", `on_budget_exceeded = "warn"`), contract.LoadOptions{}); err == nil {
		t.Fatalf("expected invalid on_budget_exceeded to fail")
	}
	if !contract.ValidDisclosure(contract.DisclosureLadder) {
		t.Fatalf("expected ladder to be a valid disclosure mode")
	}
	if contract.ValidDisclosure("invalid_mode") {
		t.Fatalf("expected invalid_mode to be rejected")
	}
}
