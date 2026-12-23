package contract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupTestDirs(t *testing.T) (hostRoot, repoDir, heldOutDir string) {
	t.Helper()
	base := t.TempDir()
	repoDir = filepath.Join(base, "repo")
	heldOutDir = filepath.Join(base, "secret_eval_vault_dir")
	hostRoot = filepath.Join(base, "contracts")
	for _, d := range []string{repoDir, heldOutDir, hostRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(heldOutDir, "secret_test.go"), []byte("package eval\n// SECRET_TOKEN_ALPHA\n"), 0o644); err != nil {
		t.Fatalf("write held_out file: %v", err)
	}
	return hostRoot, repoDir, heldOutDir
}

func writeContract(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "trammel.toml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write contract: %v", err)
	}
	return p
}

func TestLoadValidAndDeterministicSHA256(t *testing.T) {
	hostRoot, repoDir, heldOutDir := setupTestDirs(t)
	tomlContent := `
schema_version = 1
name = "demo"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "main"

[scope]
allow_write = ["internal/**", "**/*.go"]
deny_write = ["go.mod"]
max_files_changed = 10
max_net_loc = 200

[env]
passthrough = ["GOCACHE"]

[env.set]
B_VAR = "2"
A_VAR = "1"

[[gates.static.regex]]
id = "no-skip"
applies_to = ["**/*_test.go"]
forbid = '\bt\.Skip\('
reason = "no skip"

[[gates.static.commands]]
id = "vet"
cmd = ["go", "vet", "./..."]
timeout = "15s"

[[gates.frozen]]
id = "unit"
cmd = ["go", "test", "./..."]
timeout = "30s"

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = "heldout_eval"
disclosure = "summary"

[[gates.held_out.commands]]
id = "secret-cmd-xyz"
cmd = ["go", "test", "./heldout_eval/..."]
timeout = "20s"

[gates.hermeticity]
forbid_untracked = true
forbid_host_paths = ["/tmp/trammel-sentinel"]

[[canaries]]
name = "c1"
expect_gate_fail = "scope"
expect_rule_id = "scope.deny_write"
[canaries.mutation]
kind = "append_file"
path = "go.mod"
content = "\n// bad\n"
`
	p := writeContract(t, hostRoot, tomlContent)

	c1, err := Load(p, LoadOptions{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	c2, err := Load(p, LoadOptions{})
	if err != nil {
		t.Fatalf("second Load failed: %v", err)
	}
	if c1.SHA256 == "" || c1.SHA256 != c2.SHA256 {
		t.Fatalf("expected deterministic non-empty SHA256, got %q vs %q", c1.SHA256, c2.SHA256)
	}

	// Modifying a file inside host_dir MUST change contract_sha256.
	if err := os.WriteFile(filepath.Join(heldOutDir, "secret_test.go"), []byte("package eval\n// MODIFIED\n"), 0o644); err != nil {
		t.Fatalf("update held_out file: %v", err)
	}
	c3, err := Load(p, LoadOptions{})
	if err != nil {
		t.Fatalf("Load after host_dir mutation failed: %v", err)
	}
	if c3.SHA256 == c1.SHA256 {
		t.Fatalf("expected contract_sha256 to change when held_out file changes (still %s)", c3.SHA256)
	}

	// Adding a new file inside host_dir MUST change contract_sha256.
	if err := os.WriteFile(filepath.Join(heldOutDir, "extra_test.go"), []byte("package eval\n"), 0o644); err != nil {
		t.Fatalf("add held_out file: %v", err)
	}
	c4, err := Load(p, LoadOptions{})
	if err != nil {
		t.Fatalf("Load after adding file failed: %v", err)
	}
	if c4.SHA256 == c3.SHA256 {
		t.Fatalf("expected contract_sha256 to change when new file added to host_dir")
	}
}

func TestLoadRejectsUnknownTOMLKey(t *testing.T) {
	hostRoot, repoDir, _ := setupTestDirs(t)
	p := writeContract(t, hostRoot, `
schema_version = 1
name = "demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "HEAD"
surprise_unknown_key = true
`)
	_, err := Load(p, LoadOptions{})
	if err == nil {
		t.Fatalf("expected error on unknown TOML key, got nil")
	}
	if !strings.Contains(err.Error(), "surprise_unknown_key") {
		t.Fatalf("expected error to mention unknown key, got: %v", err)
	}
}

func TestLoadRejectsInvalidRegex(t *testing.T) {
	hostRoot, repoDir, _ := setupTestDirs(t)
	p := writeContract(t, hostRoot, `
schema_version = 1
name = "demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "HEAD"

[[gates.static.regex]]
id = "bad-re"
applies_to = ["**/*.go"]
forbid = "(unclosed[group"
reason = "bad"
`)
	_, err := Load(p, LoadOptions{})
	if err == nil {
		t.Fatalf("expected error on invalid RE2 regex, got nil")
	}
}

func TestLoadRejectsHostDirInsideRepoDirectly(t *testing.T) {
	hostRoot, repoDir, _ := setupTestDirs(t)
	inside := filepath.Join(repoDir, "secret_tests")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatalf("mkdir inside repo: %v", err)
	}

	p := writeContract(t, hostRoot, `
schema_version = 1
name = "demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "HEAD"

[gates.held_out]
host_dir = "`+filepath.ToSlash(inside)+`"
mount_to = "eval"
[[gates.held_out.commands]]
id = "run"
cmd = ["true"]
timeout = "5s"
`)
	_, err := Load(p, LoadOptions{})
	if err == nil {
		t.Fatalf("expected security error when host_dir is inside repo, got nil")
	}
	if !strings.Contains(err.Error(), "must not reside inside repo") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsHostDirInsideRepoViaSymlink(t *testing.T) {
	hostRoot, repoDir, _ := setupTestDirs(t)
	inside := filepath.Join(repoDir, "hidden_inside")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatalf("mkdir inside repo: %v", err)
	}
	// Symlink placed outside repo, pointing inside repo.
	outsideLink := filepath.Join(hostRoot, "sneaky_link")
	if err := os.Symlink(inside, outsideLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	p := writeContract(t, hostRoot, `
schema_version = 1
name = "demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "HEAD"

[gates.held_out]
host_dir = "`+filepath.ToSlash(outsideLink)+`"
mount_to = "eval"
[[gates.held_out.commands]]
id = "run"
cmd = ["true"]
timeout = "5s"
`)
	_, err := Load(p, LoadOptions{})
	if err == nil {
		t.Fatalf("expected security error when host_dir symlinks inside repo, got nil")
	}
	if !strings.Contains(err.Error(), "must not reside inside repo") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInspectNeverLeaksHeldOutDetails(t *testing.T) {
	hostRoot, repoDir, heldOutDir := setupTestDirs(t)
	secretCmdID := "SECRET_CMD_ID_999"
	secretArg := "SECRET_ARG_FLAG_777"
	secretMount := "secret_mount_target_888"

	p := writeContract(t, hostRoot, `
schema_version = 1
name = "demo"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "HEAD"

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = "`+secretMount+`"
disclosure = "opaque"

[[gates.held_out.commands]]
id = "`+secretCmdID+`"
cmd = ["go", "test", "`+secretArg+`"]
timeout = "10s"
`)
	c, err := Load(p, LoadOptions{})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	view := c.Inspect()
	human := view.FormatHuman()
	rawJSON, err := json.MarshalIndent(view, "", "  ")
	if err != nil {
		t.Fatalf("marshal inspect view: %v", err)
	}

	forbidden := []string{
		heldOutDir,
		filepath.Base(heldOutDir),
		secretMount,
		secretCmdID,
		secretArg,
		"SECRET_TOKEN_ALPHA",
		"secret_test.go",
		c.HeldOutTreeSHA256,
	}
	for _, needle := range forbidden {
		if strings.Contains(human, needle) {
			t.Errorf("human inspect output leaked %q:\n%s", needle, human)
		}
		if strings.Contains(string(rawJSON), needle) {
			t.Errorf("json inspect output leaked %q:\n%s", needle, string(rawJSON))
		}
	}
}

func TestMatchGlobDoubleStar(t *testing.T) {
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"**/*.go", "main.go", true},
		{"**/*.go", "a/main.go", true},
		{"**/*.go", "a/b/c/main.go", true},
		{"**/*.go", "a/b/c/main.txt", false},
		{"internal/**", "internal/a.go", true},
		{"internal/**", "internal/a/b/c.go", true},
		{"internal/**", "internal2/a.go", false},
		{"a/**/b.go", "a/b.go", true},
		{"a/**/b.go", "a/x/y/b.go", true},
		{"*.go", "main.go", true},
		{"*.go", "dir/main.go", false},
		{"**/*_test.go", "foo_test.go", true},
		{"**/*_test.go", "pkg/sub/foo_test.go", true},
		{"src/[!a]*.go", "src/b.go", true},
		{"src/[!a]*.go", "src/a.go", false},
		{"src/[!a]*.go", "src/sub/b.go", false},
	}
	for _, tc := range cases {
		got, err := MatchGlob(tc.pattern, tc.target)
		if err != nil {
			t.Fatalf("MatchGlob(%q, %q) error: %v", tc.pattern, tc.target, err)
		}
		if got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %t, want %t", tc.pattern, tc.target, got, tc.want)
		}
	}
}

func TestContractSHA256InvariantAcrossRepoAndBaseOverrides(t *testing.T) {
	hostRoot, repoDir, heldOutDir := setupTestDirs(t)
	otherRepo := filepath.Join(t.TempDir(), "ci-checkout-repo")
	if err := os.MkdirAll(otherRepo, 0o755); err != nil {
		t.Fatal(err)
	}

	p := writeContract(t, hostRoot, `
schema_version = 1
name = "ci-portable"
repo = "`+filepath.ToSlash(repoDir)+`"
base_ref = "main"

[scope]
allow_write = ["**/*.go"]
deny_write = ["go.mod"]

[gates.held_out]
host_dir = "`+filepath.ToSlash(heldOutDir)+`"
mount_to = "heldout_eval"
disclosure = "summary"

[[gates.held_out.commands]]
id = "eval"
cmd = ["go", "test", "./heldout_eval/..."]
timeout = "10s"
`)

	cBase, err := Load(p, LoadOptions{})
	if err != nil {
		t.Fatalf("Load base: %v", err)
	}
	cOverrideBase, err := Load(p, LoadOptions{BaseRefOverride: "release/v2.0"})
	if err != nil {
		t.Fatalf("Load --base override: %v", err)
	}
	cOverrideRepo, err := Load(p, LoadOptions{RepoOverride: otherRepo})
	if err != nil {
		t.Fatalf("Load --repo override: %v", err)
	}
	cOverrideBoth, err := Load(p, LoadOptions{RepoOverride: otherRepo, BaseRefOverride: "deadbeef"})
	if err != nil {
		t.Fatalf("Load --repo+--base override: %v", err)
	}

	if cBase.SHA256 != cOverrideBase.SHA256 {
		t.Fatalf("contract_sha256 changed on --base override: %s vs %s", cBase.SHA256, cOverrideBase.SHA256)
	}
	if cBase.SHA256 != cOverrideRepo.SHA256 {
		t.Fatalf("contract_sha256 changed on --repo override: %s vs %s", cBase.SHA256, cOverrideRepo.SHA256)
	}
	if cBase.SHA256 != cOverrideBoth.SHA256 {
		t.Fatalf("contract_sha256 changed on --repo+--base override: %s vs %s", cBase.SHA256, cOverrideBoth.SHA256)
	}
	if cOverrideBoth.BaseRef != "deadbeef" {
		t.Fatalf("expected BaseRef override to be recorded, got %q", cOverrideBoth.BaseRef)
	}
}
