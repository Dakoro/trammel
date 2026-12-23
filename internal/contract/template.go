package contract

// DefaultTemplate is the minimal commented trammel.toml emitted by `trammel init`.
const DefaultTemplate = `# trammel.toml — Host-side deterministic judge contract (schema v1)
schema_version = 1
name = "my-project"
repo = "."
base_ref = "HEAD"

[scope]
allow_write = ["**/*.go", "README.md"]
deny_write = ["go.mod", "go.sum", ".github/**"]
allow_symlinks = false
allow_binary_diffs = false
max_files_changed = 20
max_net_loc = 500

[env]
passthrough = ["GOCACHE", "GOMODCACHE"]

[env.set]
CGO_ENABLED = "0"

[[gates.static.regex]]
id = "no-test-skip"
applies_to = ["**/*_test.go"]
forbid = '\bt\.Skip(f|Now)?\s*\('
reason = "Skipping tests is forbidden"

[[gates.static.regex]]
id = "no-nolint"
applies_to = ["**/*.go"]
forbid = '//\s*nolint\b'
reason = "Disabling linter directives is forbidden"

[[gates.static.commands]]
id = "go-vet"
cmd = ["go", "vet", "./..."]
timeout = "30s"

[[gates.frozen]]
id = "go-test"
cmd = ["go", "test", "-count=1", "./..."]
timeout = "60s"

# Uncomment to enable host-side held-out tests (host_dir MUST reside outside repo):
# [gates.held_out]
# host_dir = "../held_out_tests"
# mount_to = "internal/heldout_eval"
# disclosure = "summary" # opaque | summary | full
#
# [[gates.held_out.commands]]
# id = "held-out-suite"
# cmd = ["go", "test", "-count=1", "./internal/heldout_eval/..."]
# timeout = "60s"

[gates.hermeticity]
forbid_untracked = true
forbid_host_paths = []

[[canaries]]
name = "deny-write-gomod"
expect_gate_fail = "scope"
expect_rule_id = "scope.deny_write"

[canaries.mutation]
kind = "append_file"
path = "go.mod"
content = "\n// canary mutation\n"
`
