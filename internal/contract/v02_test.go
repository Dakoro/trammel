package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlaceholdersHashInvarianceAndExpansion(t *testing.T) {
	hostRoot, repoA, _ := setupTestDirs(t)
	repoB := filepath.Join(t.TempDir(), "dgx-spark-repo")
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatal(err)
	}

	p := writeContract(t, hostRoot, `
schema_version = 1
name = "portable-placeholders"
repo = "`+filepath.ToSlash(repoA)+`"
base_ref = "main"

[env.set]
VENV_BIN = "${REPO}/.venv/bin"
WORK_ROOT = "${WORKTREE}/src"

[[gates.frozen]]
id = "portable-check"
cmd = ["${REPO}/.venv/bin/pytest", "${WORKTREE}/tests"]
timeout = "30s"
`)

	cA, err := Load(p, LoadOptions{})
	if err != nil {
		t.Fatalf("Load repoA: %v", err)
	}
	cB, err := Load(p, LoadOptions{RepoOverride: repoB})
	if err != nil {
		t.Fatalf("Load repoB: %v", err)
	}
	if cA.SHA256 != cB.SHA256 {
		t.Fatalf("contract_sha256 changed across --repo with placeholders: %s vs %s", cA.SHA256, cB.SHA256)
	}
	// Stored contract values remain unexpanded.
	if cA.Gates.Frozen[0].Cmd[0] != "${REPO}/.venv/bin/pytest" {
		t.Fatalf("expected raw placeholder to remain unexpanded in contract, got %q", cA.Gates.Frozen[0].Cmd[0])
	}

	expandedCmd := ExpandCommand(cB.Gates.Frozen[0].Cmd, "/canon/repo", "/tmp/wt-1")
	if expandedCmd[0] != "/canon/repo/.venv/bin/pytest" || expandedCmd[1] != "/tmp/wt-1/tests" {
		t.Fatalf("unexpected ExpandCommand result: %v", expandedCmd)
	}
	expandedEnv := ExpandEnvSet(cB.Env.Set, "/canon/repo", "/tmp/wt-1")
	if expandedEnv["VENV_BIN"] != "/canon/repo/.venv/bin" || expandedEnv["WORK_ROOT"] != "/tmp/wt-1/src" {
		t.Fatalf("unexpected ExpandEnvSet result: %v", expandedEnv)
	}
}

func TestMetricsContractValidation(t *testing.T) {
	hostRoot, repoDir, _ := setupTestDirs(t)
	baseHeader := `
schema_version = 1
name = "metrics-validation"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "main"
`

	// Valid contract with both json_path and parse_regex commands.
	validPath := writeContract(t, hostRoot, baseHeader+`
[gates.metrics]
allow_bloat_reduction = true

[[gates.metrics.commands]]
id = "bench-p99"
cmd = ["sh", "-c", "echo '{\"summary\":{\"p99_ms\":12.5}}'"]
timeout = "30s"
json_path = "summary.p99_ms"
direction = "lower_is_better"
min_gain = 1.0
max_regression = 0.25

[[gates.metrics.commands]]
id = "accuracy"
cmd = ["sh", "-c", "echo 'score=95.4'"]
parse_regex = "score=([0-9]+(?:\\.[0-9]+)?)"
direction = "higher_is_better"
min_gain = 0.5
`)
	c, err := Load(validPath, LoadOptions{})
	if err != nil {
		t.Fatalf("expected valid metrics contract to load, got error: %v", err)
	}
	if !c.Gates.Metrics.IsConfigured() || !c.Gates.Metrics.AllowBloatReduction || len(c.Gates.Metrics.Commands) != 2 {
		t.Fatalf("unexpected loaded metrics gate: %+v", c.Gates.Metrics)
	}
	if c.Gates.Metrics.Commands[1].CompiledRegex == nil {
		t.Fatalf("expected parse_regex to be pre-compiled")
	}

	invalidCases := []struct {
		name    string
		snippet string
		wantErr string
	}{
		{
			name: "neither json_path nor parse_regex",
			snippet: `
[[gates.metrics.commands]]
id = "m1"
cmd = ["true"]
direction = "lower_is_better"
`,
			wantErr: "exactly one of json_path or parse_regex",
		},
		{
			name: "both json_path and parse_regex",
			snippet: `
[[gates.metrics.commands]]
id = "m1"
cmd = ["true"]
json_path = "a.b"
parse_regex = "x=([0-9]+)"
direction = "lower_is_better"
`,
			wantErr: "exactly one of json_path or parse_regex",
		},
		{
			name: "parse_regex without capturing group",
			snippet: `
[[gates.metrics.commands]]
id = "m1"
cmd = ["true"]
parse_regex = "score=[0-9]+"
direction = "higher_is_better"
`,
			wantErr: "at least one capturing group",
		},
		{
			name: "invalid json_path empty segment",
			snippet: `
[[gates.metrics.commands]]
id = "m1"
cmd = ["true"]
json_path = "summary..p99"
direction = "lower_is_better"
`,
			wantErr: "empty segment",
		},
		{
			name: "invalid direction",
			snippet: `
[[gates.metrics.commands]]
id = "m1"
cmd = ["true"]
json_path = "p99"
direction = "sideways"
`,
			wantErr: "direction must be",
		},
		{
			name: "negative max_regression",
			snippet: `
[[gates.metrics.commands]]
id = "m1"
cmd = ["true"]
json_path = "p99"
direction = "lower_is_better"
max_regression = -0.1
`,
			wantErr: "max_regression",
		},
		{
			name: "duplicate metric id",
			snippet: `
[[gates.metrics.commands]]
id = "dup"
cmd = ["true"]
json_path = "a"
direction = "lower_is_better"

[[gates.metrics.commands]]
id = "dup"
cmd = ["true"]
json_path = "b"
direction = "higher_is_better"
`,
			wantErr: "duplicate rule id",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeContract(t, hostRoot, baseHeader+tc.snippet)
			_, err := Load(p, LoadOptions{})
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestCanonicalPathResolvesDanglingSymlinkInsideRepo(t *testing.T) {
	hostRoot, repoDir, _ := setupTestDirs(t)
	canonRepo, err := CanonicalPath(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(hostRoot, "dangling.db")
	targetInsideRepo := filepath.Join(repoDir, "nonexistent.db")
	if err := os.Symlink(targetInsideRepo, danglingLink); err != nil {
		t.Fatal(err)
	}

	resolved, err := CanonicalPath(danglingLink)
	if err != nil {
		t.Fatalf("CanonicalPath(danglingLink): %v", err)
	}
	if !IsPathWithin(canonRepo, resolved) {
		t.Fatalf("expected dangling symlink %q -> %q to resolve inside repo %q", danglingLink, resolved, canonRepo)
	}
}
