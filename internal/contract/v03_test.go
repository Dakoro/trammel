package contract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestForbidIgnoredArtifactsContractSHA256Compatibility(t *testing.T) {
	hostRoot, repoDir, _ := setupTestDirs(t)

	baseHeader := `
schema_version = 1
name = "hermeticity-compat"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "main"

[gates.hermeticity]
forbid_untracked = true
`
	pAbsent := writeContract(t, hostRoot, baseHeader)
	pFalse := writeContract(t, t.TempDir(), baseHeader+"forbid_ignored_artifacts = false\n")
	pTrue := writeContract(t, t.TempDir(), baseHeader+"forbid_ignored_artifacts = true\n")

	cAbsent, err := Load(pAbsent, LoadOptions{})
	if err != nil {
		t.Fatalf("Load absent: %v", err)
	}
	cFalse, err := Load(pFalse, LoadOptions{})
	if err != nil {
		t.Fatalf("Load false: %v", err)
	}
	cTrue, err := Load(pTrue, LoadOptions{})
	if err != nil {
		t.Fatalf("Load true: %v", err)
	}

	if cAbsent.SHA256 != cFalse.SHA256 {
		t.Fatalf("contract_sha256 drifted when forbid_ignored_artifacts=false vs absent: %s != %s",
			cAbsent.SHA256, cFalse.SHA256)
	}
	if cAbsent.SHA256 == cTrue.SHA256 {
		t.Fatalf("expected contract_sha256 to change when forbid_ignored_artifacts=true, still %s", cTrue.SHA256)
	}
	if cAbsent.Gates.Hermeticity.ForbidIgnoredArtifacts {
		t.Fatalf("expected default ForbidIgnoredArtifacts=false")
	}
	if !cTrue.Gates.Hermeticity.ForbidIgnoredArtifacts {
		t.Fatalf("expected ForbidIgnoredArtifacts=true")
	}

	// Verify examples/go-demo/trammel.toml keeps its exact v0.1/v0.2 contract_sha256.
	demoContract := filepath.Join("..", "..", "examples", "go-demo", "trammel.toml")
	if _, err := os.Stat(demoContract); err == nil {
		demo, err := Load(demoContract, LoadOptions{RepoOverride: repoDir})
		if err != nil {
			t.Fatalf("Load examples/go-demo/trammel.toml: %v", err)
		}
		const wantDemoSHA = "aa49907288b87d3f4583fc2cfc93c9f04f9cd29d4e897b43b0d6a24d874ed7e7"
		if demo.SHA256 != wantDemoSHA {
			t.Fatalf("examples/go-demo contract_sha256 regression: got %s, want %s", demo.SHA256, wantDemoSHA)
		}
		view := demo.Inspect()
		if !view.Gates.HeldOut.Enabled || view.Gates.HeldOut.CommandCount != 1 {
			t.Fatalf("unexpected inspect held_out view: %+v", view.Gates.HeldOut)
		}
		if view.Sandbox != nil {
			t.Fatalf("expected nil Sandbox in inspect when [sandbox] is absent, got %+v", view.Sandbox)
		}
	}
}

func TestSandboxValidationAndInspect(t *testing.T) {
	hostRoot, repoDir, heldOutDir := setupTestDirs(t)
	safeExtraDir := filepath.Join(t.TempDir(), "ro-cache")
	if err := os.MkdirAll(safeExtraDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Symlinks pointing into repo and held_out.host_dir to verify canonical resolution.
	symlinkToRepo := filepath.Join(t.TempDir(), "link-to-repo")
	if err := os.Symlink(repoDir, symlinkToRepo); err != nil {
		t.Fatal(err)
	}
	symlinkToHeldOut := filepath.Join(t.TempDir(), "link-to-heldout")
	if err := os.Symlink(heldOutDir, symlinkToHeldOut); err != nil {
		t.Fatal(err)
	}

	baseHeader := `
schema_version = 1
name = "sandbox-validation"
repo = "` + filepath.ToSlash(repoDir) + `"
base_ref = "main"

[gates.held_out]
host_dir = "` + filepath.ToSlash(heldOutDir) + `"
mount_to = "secret_eval"
disclosure = "summary"

[[gates.held_out.commands]]
id = "ho-1"
cmd = ["true"]
`

	// Valid complete [sandbox] config.
	validPath := writeContract(t, hostRoot, baseHeader+`
[sandbox]
driver = "docker"
image = "python:3.12-slim"
network = "none"
read_only_root = true
cpus = "2"
memory = "4g"
workdir = "/work"
extra_ro_mounts = ["`+filepath.ToSlash(safeExtraDir)+`:/opt/cache"]
`)
	c, err := Load(validPath, LoadOptions{})
	if err != nil {
		t.Fatalf("expected valid sandbox contract to load, got: %v", err)
	}
	if c.Sandbox == nil || c.Sandbox.EffectiveDriver() != SandboxDriverDocker ||
		c.Sandbox.EffectiveNetwork() != SandboxNetworkNone ||
		!c.Sandbox.EffectiveReadOnlyRoot() ||
		c.Sandbox.EffectiveWorkdir() != "/work" ||
		len(c.Sandbox.ResolvedExtraROMounts) != 1 ||
		c.Sandbox.ResolvedExtraROMounts[0].ContainerPath != "/opt/cache" {
		t.Fatalf("unexpected parsed sandbox: %+v", c.Sandbox)
	}

	// Inspect must expose [sandbox] without leaking held_out.host_dir.
	view := c.Inspect()
	if view.Sandbox == nil || view.Sandbox.Driver != "docker" || view.Sandbox.Image != "python:3.12-slim" {
		t.Fatalf("unexpected inspect sandbox view: %+v", view.Sandbox)
	}
	rawJSON, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), heldOutDir) || strings.Contains(view.FormatHuman(), heldOutDir) {
		t.Fatalf("inspect output leaked held_out.host_dir")
	}

	// Invalid [sandbox] cases must all fail closed.
	invalidCases := []struct {
		name    string
		snippet string
		wantErr string
	}{
		{
			name: "invalid driver",
			snippet: `
[sandbox]
driver = "firecracker"
`,
			wantErr: "sandbox.driver",
		},
		{
			name: "docker without image",
			snippet: `
[sandbox]
driver = "docker"
`,
			wantErr: "sandbox.image is required",
		},
		{
			name: "invalid network",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
network = "bridge"
`,
			wantErr: "sandbox.network",
		},
		{
			name: "relative workdir",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
workdir = "work"
`,
			wantErr: "sandbox.workdir",
		},
		{
			name: "extra_ro_mounts malformed",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
extra_ro_mounts = ["/tmp/only-one-part"]
`,
			wantErr: "expected <host_path>:<container_path>",
		},
		{
			name: "extra_ro_mounts container equals workdir",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
extra_ro_mounts = ["` + filepath.ToSlash(safeExtraDir) + `:/work"]
`,
			wantErr: "must not equal sandbox.workdir",
		},
		{
			name: "extra_ro_mounts points inside repo",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
extra_ro_mounts = ["` + filepath.ToSlash(repoDir) + `:/mnt/repo"]
`,
			wantErr: "must not overlap repo",
		},
		{
			name: "extra_ro_mounts symlink to repo",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
extra_ro_mounts = ["` + filepath.ToSlash(symlinkToRepo) + `:/mnt/repo"]
`,
			wantErr: "must not overlap repo",
		},
		{
			name: "extra_ro_mounts points to held_out host_dir",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
extra_ro_mounts = ["` + filepath.ToSlash(heldOutDir) + `:/mnt/secret"]
`,
			wantErr: "must not overlap gates.held_out.host_dir",
		},
		{
			name: "extra_ro_mounts symlink to held_out host_dir",
			snippet: `
[sandbox]
driver = "docker"
image = "alpine:latest"
extra_ro_mounts = ["` + filepath.ToSlash(symlinkToHeldOut) + `:/mnt/secret"]
`,
			wantErr: "must not overlap gates.held_out.host_dir",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeContract(t, t.TempDir(), baseHeader+tc.snippet)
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
