# trammel

`trammel` is a deterministic, out-of-sandbox judge for coding agents (Claude Code, Codex, OpenCode, Pi, Antigravity, OpenHands, CI).

It evaluates candidate diffs, branches, or working trees inside ephemeral detached `git worktree`s (with Git hooks neutralized via `-c core.hooksPath=/dev/null`, locally or inside hardened `docker` / `podman` (rootless) / `apple-container` / `openshell` sandboxes) against a host-frozen contract (`trammel.toml`), keeps held-out tests and SQLite telemetry physically separated from the workspace (optionally served across an OS-UID boundary via `trammel authority serve` with kernel `SO_PEERCRED`/`LOCAL_PEERCRED`), enforces anti-probing disclosure controls (`opaque | summary | ladder | full`, `max_queries_per_task`, `ho-01` rule-ID pseudonymization, Wiedmann micro-diff burst detection), ingests `SARIF v2.1` static analyzer output, tracks and exports strictly typed dead-ends, compares models/harnesses across replicates with median/IQR dispersion and token/cost accounting, supports blinded ablation studies, promotes verified changes atomically with crash-resilient *Write-Ahead Intent* + anti-TOCTOU guarantees and cryptographic `in-toto Statement v1` + `DSSE Ed25519` receipts, provides a structured out-of-verdicts escalation channel (`trammel escalate`), exposes a read-only audited MCP server over `stdio`, audits host security and recovers crashed promotions via `trammel doctor`, and proves with negative & positive mutation canaries (`trammel canary`) that guardrails neither silently regress nor over-reject.

## Architecture & Security Invariants

- **Single static binary (`CGO_ENABLED=0`, Go ≥ 1.24)** — zero LLM calls, strictly 3 direct external dependencies (`github.com/BurntSushi/toml`, pure-Go `modernc.org/sqlite`, and `github.com/modelcontextprotocol/go-sdk`).
- **Physical host / workspace separation (fail-closed, `exit_code = 2`)** — `trammel.toml`, `gates.held_out.host_dir`, `--audit-log`, `--mcp-audit-log`, `--db`, `escalate --out`, and `blind-diff --manifest` must reside outside the target repository (and `--manifest` outside `--out`), verified after canonical symlink resolution including dangling symlinks.
- **Zero in-place mutation & hook neutralization during verification** — resolves `base_ref` to an immutable SHA (`LC_ALL=C`, `GIT_TERMINAL_PROMPT=0`), checks out a temporary `git -c core.hooksPath=/dev/null worktree add --detach` (neutralizing malicious `.git/hooks/*` in untrusted repositories), applies the candidate patch cleanly (`git apply --check` + `git apply`, no 3-way merge), and always tears down the worktree (including on `SIGINT`/`SIGTERM`).
- **Crash-consistent SQLite WAL (`PRAGMA synchronous = FULL`)** — Linux Open File Description (OFD) locks (`sqlite.OFDLocking(true)`), macOS `fullfsync` + `checkpoint_fullfsync`, `core.fsync=all` on Git promotion mutations, and *Write-Ahead Intent* (`IN_FLIGHT` → Git mutate → `PROMOTED`) formally modeled in [docs/design/specs/promote.tla](docs/design/specs/promote.tla).
- **Filesystem confinement (`os.Root`)** — all worktree file inspection uses `os.OpenRoot(worktreeDir)` to block `../` traversal and escaping symlinks; symlinks and binary diffs are forbidden by default.
- **Sanitized & isolated execution** — `LocalRunner` builds a minimal environment from scratch (`PATH`, disposable `HOME`/`TMPDIR`, explicit `env.passthrough`/`env.set`), isolates every command in its own Unix process group (`Setpgid: true`), kills the full process tree (`-pgid`) on timeout, and bounds `stdout`/`stderr` capture (64 KiB default). `DockerRunner` and `OpenShellRunner` execute commands inside isolated sandboxes with zero silent fallback to `local`.
- **Determinism & non-leakage** — strict TOML decoding (`md.Undecoded()`), RE2 stdlib regexes, portable `${REPO}` / `${WORKTREE}` placeholders expanded only at execution time (after `contract_sha256` computation), structural redaction of `held_out` output across `verify`, `promote`, `dead-ends`, `compare`, and `mcp serve`, and guaranteed JSON `ERROR` payloads on `exit_code = 2` whenever `--format json` is requested.

## Quickstart

```sh
# Build static binary
make build

# Generate a starter contract
./trammel init --out trammel.toml

# Inspect contract SHA-256 and public rules (never leaks held_out details)
./trammel inspect --contract examples/go-demo/trammel.toml

# Run the end-to-end demo (canary + valid patch + cheating patch)
make demo
```

## CLI Reference

| Command | Purpose |
| --- | --- |
| `trammel init [--out trammel.toml]` | Write a commented v1 contract template |
| `trammel inspect (--contract <path> \| --authority-socket <path.sock>) [--repo <dir>] [--base <ref>] [--format human\|json]` | Display `contract_sha256` and public rules (including `[sandbox]` if configured and `held_out.command_count` only) without exposing `held_out` |
| `trammel verify (--contract <path> \| --authority-socket <path.sock>) (--diff <file\|-> \| --branch <ref> \| --worktree <dir>) [--repo <dir>] [--base <ref>] [--stage plan\|final] [--disclosure opaque\|summary\|ladder\|full] [--max-held-out-queries <N>] [--sandbox local\|docker\|podman\|apple-container\|openshell] [--format human\|json] [--keep-going] [--audit-log <host-jsonl>] [--db <host-sqlite>] [--model <m>] [--harness <h>] [--harness-version <v>] [--tokens-in <N>] [--tokens-out <N>] [--cost-usd <F>] [--task-id <id>] [--label <l>]` | Evaluate a candidate change (`plan`: `apply → scope → static`; `final`: `+ frozen → held_out → [metrics] → hermeticity`), enforcing query budgets, micro-diff probing detection, rule-ID pseudonymization, `SARIF v2.1` static parsing, and `ladder` high-water masking |
| `trammel canary --contract <path> [--repo <dir>] [--base <ref>] [--sandbox local\|docker\|podman\|apple-container\|openshell] [--jobs N] [--only name,...] [--skip-baseline] [--no-progress] [--db <host-sqlite>] [--no-baseline-cache] [--format human\|json]` | Verify baseline empty diff passes, then replay negative (`expect = "FAIL"`) and positive (`expect = "PASS"`) mutation canaries concurrently with strict zero-offset hunk anchoring (`canary.hunk_drift`) |
| `trammel dead-ends [--db <host-sqlite> \| --authority-socket <path.sock>] [--format human\|json] (list \| show <id> \| check \| export) [--base-sha <sha>] [--since <dur\|RFC3339>]` | Inspect, pre-check (`exit 1` on known dead-end without creating a worktree), or export strictly typed, bounded dead-end records (`json\|markdown`) free of untrusted free-text summaries/counterexamples |
| `trammel compare --contract <path> --db <host-sqlite> --task-id <id> --candidate <spec> [...] [--replicates N] [--group-by-candidate] [--tokens-in <N>] [--tokens-out <N>] [--cost-usd <F>] [--harness-version <v>] [--sandbox local\|docker\|podman\|apple-container\|openshell] [options]` | Run a multi-model / multi-harness tournament (with optional replicates, median/IQR dispersion, and token/cost-per-pass accounting) on the same `(contract_sha256, base_sha)` |
| `trammel compare --db <host-sqlite> --from-db (--contract <path> \| --contract-sha <sha>) [--base-sha <sha>] [--task-id <id>] [--group-by-candidate] [--format human\|json]` | Rank previously recorded runs directly from SQLite (`redacted_verdict_json` only) with optional grouped replicate statistics |
| `trammel promote (--contract <path> \| --authority-socket <path.sock>) (--diff <file\|-> \| --branch <ref> \| --run-id <id>) [--mode apply\|commit\|ff-merge] [--sign-key <host.pem> --receipt-out <path.intoto.json>] [--sandbox local\|docker\|podman\|apple-container\|openshell] [options]` | Atomically verify (`--stage final`) and promote a verified candidate with *Write-Ahead Intent* crash recovery (`SIGKILL`), `Flock`, anti-TOCTOU re-checks, `-c core.fsync=all`, audit trailers, and optional `in-toto` DSSE Ed25519 receipt signing |
| `trammel keygen --out-private <host.pem> --out-public <host.pub.pem> [--repo <dir>] [--format human\|json]` | Generate an Ed25519 PKCS#8/PKIX signing key pair (`0600`/`0644`) strictly outside any git repository |
| `trammel receipt verify --receipt <path.intoto.json> --pub-key <host.pub.pem> [--repo <dir>] [--expect-commit <sha>] [--expect-contract-sha <sha>] [--format human\|json]` | Verify a DSSE Ed25519 `in-toto Statement v1` promotion receipt (`exit 0` valid, `1` invalid/tampered, `2` I/O error) |
| `trammel escalate (--contract <path> --out <host-escalations.jsonl> \| --authority-socket <path.sock>) --reason <spec_conflict\|insufficient_spec\|env_defect> --evidence-file <path> [--repo <dir>] [--base <ref>] [--task-id <id>] [--model <m>] [--harness <h>] [--format human\|json]` | Record a structured, bounded (`<= 64 KiB` excerpt + full SHA-256) out-of-verdicts escalation to an isolated host JSONL file under `Flock` without touching `trammel.db` |
| `trammel authority serve --socket <path.sock> --contract <path> [--db <host-sqlite>] [--audit-log <host-jsonl>] [--escalations-out <host-jsonl>] [--sign-key <host.pem>] [--allow-promote] [--allowed-uid <uids>] [--socket-mode 0660] [--max-diff-bytes 10485760] [--sandbox ...]` | Run a local Unix-socket judge daemon under a dedicated OS UID with kernel `SO_PEERCRED`/`LOCAL_PEERCRED` caller authentication (forbids `disclosure=full`, disables `promote` by default) |
| `trammel doctor [--contract <path>] [--db <host-sqlite>] [--repo <dir>] [--authority-socket <path.sock>] [--reconcile] [--format human\|json]` | Audit host/repo separation, permissions, UID isolation, Linux `ptrace_scope`, sandbox runners (`docker`, `podman`, `apple-container`, `openshell`), SQLite integrity, authority socket, and orphaned `IN_FLIGHT` promotions |
| `trammel mcp serve --readonly (--contract <path> [--db <host-sqlite>] [--repo <dir>] \| --authority-socket <path.sock>) [--mcp-audit-log <host-jsonl>] [--transport stdio]` | Serve a strictly read-only MCP server over `stdio` (either reading a local contract/read-only DB directly, or delegating exclusively to `trammel authority serve` over `--authority-socket` with zero filesystem access to `/etc/trammel/` or `trammel.db`), with deterministic alphabetical `tools/list` / `resources/list` and optional `Flock`-protected JSONL invocation audit logging (`args_sha256` only) |
| `trammel blind-diff --repo <dir> --base <ref> --out <dir> --manifest <host-manifest.json> [--seed N] [--format human\|json] <condition:replicate:ref_or_diff> ...` | Extract, strip identifying headers, shuffle, and write anonymized `cand-XX.diff` files while keeping the secret mapping strictly outside `--repo` and `--out` |
| `trammel score --spec <prereg.json> --manifest <host-manifest.json> --results <graded.json> [--format human\|json]` | Deterministically score blind-graded ablation replicates, disqualify leaked entries, prune broader conditions lacking median gain or regressing probes, and emit `PROMOTE`, `HOLD`, or `REJECT` |

---

## Atomic Anti-TOCTOU Promotion (`trammel promote`)

`trammel promote` enforces a strict 4-phase sequence (`precheck → verify → lock → apply`) so no stale verification, dirty working tree, branch mismatch, or concurrent contract/`held_out` edit can slip past the judge:

1. **Precheck (`exit_code = 2`)** — validates single source (`--diff`, `--branch`, or `--run-id` loaded autonomously from SQLite `run_diffs`), verifies `--db` and `held_out.host_dir` reside outside `repo`, checks that `repo` is strictly clean (`git status --porcelain` empty, no `MERGE_HEAD`/`rebase-merge`/`rebase-apply`/`CHERRY_PICK_HEAD`), checks `--target-branch` matches checked-out `HEAD` (never implicit `git checkout`), verifies `--expect-base-sha` / `--expect-contract-sha` (`promote.toctou_mismatch`), and pins the candidate diff bytes (and `branch_sha` for `ff-merge`) in memory.
2. **Fresh verification (`verify --stage final`)** — always re-runs the full `final` pipeline in an ephemeral worktree pinned on `(base_sha, diff)`. Past `PASS` verdicts never bypass this step. On `FAIL`, records in SQLite (`runs`, `run_diffs`, `dead_ends`, `promotions` as `REJECTED`), leaves the repo untouched, and returns `exit_code = 1` with disclosure-filtered output.
3. **Exclusive cross-process lock, crash reconciliation & anti-TOCTOU re-check (`syscall.Flock`)** — acquires an exclusive lock on `<lock_dir>/<sha256(realRepoPath)>.lock` (`lock_dir` = parent of `--db`, or `$TMPDIR/trammel-locks`), idempotently reconciles any orphaned `IN_FLIGHT` promotion left by a prior `SIGKILL` (`COMMITTED_RECONCILED` when Git `HEAD` carries matching Trammel trailers / `ff-merge` diff hash, `ABORTED_CRASH` when pre-mutation or cleanly revertible interrupted apply, or fail-closed `CONFLICT_MANUAL` with `exit_code = 2` and `reason = "promote.reconcile_conflict"` without overwriting Git), and re-verifies under lock that `HEAD == base_sha`, `--target-branch` is unchanged, `repo` is still strictly clean, and a full reload of `trammel.toml` + `held_out` tree produces the exact same `contract_sha256`. Any drift aborts cleanly with `exit_code = 2` (`promote.toctou_drift`).
4. **Write-Ahead Intent, atomic application & rollback (under lock):**
   - `--dry-run` — reports `READY` (`exit_code = 0`) without modifying the repository.
   - Otherwise, inserts a durable `IN_FLIGHT` row (`PRAGMA synchronous = FULL`) before mutating Git, executes Git mutations with `-c core.fsync=all`, and transitions the row to `PROMOTED` (`FinalizePromotion`). See [docs/design/specs/promote.tla](docs/design/specs/promote.tla) for the TLA+ state machine and safety invariants.
   - `--mode apply` — `git -c core.fsync=all apply`.
   - `--mode commit` (default) — `git -c core.fsync=all apply --index` then `git -c core.fsync=all commit` with `--commit-message` (or default `trammel promote: <contract> (<diff_sha12>)`) and mandatory Git trailers:
     ```text
     Trammel-Contract-SHA256: <contract_sha256>
     Trammel-Base-SHA: <base_sha>
     Trammel-Diff-SHA256: <diff_sha256>
     ```
     If `git commit` or DB finalization fails, `trammel` immediately rolls back via `git reset --hard <base_sha>`.
   - `--mode ff-merge` (`--branch` only) — `git -c core.fsync=all merge --ff-only <pinned_branch_sha>`.

```sh
# Dry-run with explicit TOCTOU expectations
./trammel promote \
  --contract /host/trammel.toml \
  --run-id <verified-run-id> \
  --db /host/trammel.db \
  --target-branch main \
  --expect-base-sha <head-sha> \
  --expect-contract-sha <contract-sha256> \
  --dry-run \
  --format json

# Commit verified branch or diff with trailers
./trammel promote \
  --contract /host/trammel.toml \
  --branch cand/fix-42 \
  --db /host/trammel.db \
  --target-branch main \
  --mode commit \
  --commit-message "fix: resolve edge case #42"
```

---

## Read-Only MCP Server (`trammel mcp serve --readonly`)

`trammel mcp serve` exposes a strictly read-only Model Context Protocol server over `stdio` (`stdout` carries JSON-RPC exclusively; diagnostics go to `stderr`).

- `--readonly` is **mandatory** (`exit_code = 2` if omitted).
- `--transport` only accepts `stdio`.
- Exactly one source mode is required (`exit_code = 2` otherwise):
  - **Direct mode:** `--contract <path>` (plus optional `--db <host-sqlite>` opened with `?mode=ro` + `PRAGMA query_only = ON;` and optional `--repo <dir>`).
  - **Authority-socket mode (`v1.0.1`):** `--authority-socket <path.sock>` (mutually exclusive with `--contract`, `--db`, and `--repo`). Runs a startup `inspect` preflight over the Unix socket (`SO_PEERCRED`/`LOCAL_PEERCRED`), never opens any local contract or SQLite file, and routes all 5 tools and 2 resources live through `trammel authority serve`.
- Optional `--mcp-audit-log <host-jsonl>` (must reside outside `repo`, verified against the contract's repo or the authority's `inspect.repo`, including dangling symlinks) appends one `Flock`-synchronized JSONL audit record (`0600`) per tool call and resource read with `contract_sha256`, `args_sha256` (never raw diffs or cleartext arguments), `duration_ms`, `status`, and `result_bytes`.
- No tool or resource can access `gates.held_out.host_dir`, held-out commands, or raw `runs.verdict_json`.
- All MCP `dead-ends` tools and resources (`trammel_dead_ends_list`, `trammel_dead_ends_check`, `trammel_dead_ends_export`, `trammel://dead-ends/latest`) expose strictly typed, bounded records only (never free-text `summary` or `counterexample`, blocking MCP06/ASI06 prompt injection).

### Exposed Tools (all annotated `readOnlyHint: true`)

| Tool | Description |
| --- | --- |
| `trammel_inspect` | Public non-leaking contract view identical to `trammel inspect --format json` |
| `trammel_dead_ends_list` | Filter strictly typed, bounded dead-ends (`contract_sha`, `base_sha`, `since`, `model`, `harness`, `gate`, `task_id`, `limit`; no free-text `summary`/`counterexample`) |
| `trammel_dead_ends_check` | In-memory dead-end check (`diff`, optional `base_ref` resolved read-only via `git rev-parse`, zero worktrees) returning `{known, dead_end?}` with strictly typed, bounded fields only |
| `trammel_dead_ends_export` | Export strictly typed, bounded dead-end records (`contract_sha`, `base_sha`, `since`, `task_id`, `format`: `markdown\|json`) free of untrusted free-text summaries/counterexamples |
| `trammel_compare_summary` | Read-only `--from-db` ranking computed strictly from `redacted_verdict_json` |

### Exposed Resources

- `trammel://contract/public` (`application/json`) — public contract inspection view.
- `trammel://dead-ends/latest` (`text/markdown`) — markdown brief of the latest 20 dead-ends for the active contract.

### Example Client Configuration (`stdio`)

**Dedicated-UID authority daemon mode (recommended — zero agent access to `/etc/trammel/` or `trammel.db`):**

```json
{
  "mcpServers": {
    "trammel": {
      "command": "/usr/local/bin/trammel",
      "args": [
        "mcp", "serve",
        "--readonly",
        "--authority-socket", "/run/trammel/my-project.sock",
        "--mcp-audit-log", "/home/aidev/.local/state/trammel/mcp-audit.jsonl",
        "--transport", "stdio"
      ]
    }
  }
}
```

**Direct local read-only mode:**

```json
{
  "mcpServers": {
    "trammel": {
      "command": "/usr/local/bin/trammel",
      "args": [
        "mcp", "serve",
        "--readonly",
        "--contract", "/host/contracts/my-repo/trammel.toml",
        "--db", "/host/state/trammel.db",
        "--transport", "stdio"
      ]
    }
  }
}
```

---

## Isolated Runners (`[sandbox]` & `--sandbox local|docker|podman|apple-container|openshell`)

Contracts (`schema_version = 1`) accept an optional `[sandbox]` block (omitting `[sandbox]` preserves the exact `contract_sha256` of existing contracts):

```toml
[sandbox]
driver = "podman"           # "local" (default) | "docker" | "podman" | "apple-container" | "openshell"
image = "python:3.12-slim"  # required for docker, podman, and apple-container
network = "none"            # "none" (default) | "host" (explicit opt-in)
read_only_root = true       # default true: --read-only --tmpfs /tmp:rw,nosuid,nodev,exec
cpus = "2"                  # optional
memory = "4g"               # optional
workdir = "/work"           # default "/work"
openshell_bin = "openshell" # optional (TRAMMEL_OPENSHELL_BIN > openshell_bin > "openshell")
openshell_profile = ""      # optional NVIDIA OpenShell profile/policy
extra_ro_mounts = []        # "<host_path>:<container_path>" mounted :ro (must not overlap repo or held_out)
```

### Isolation & Fail-Closed Guarantees

- **Zero silent fallback:** requesting `docker`, `podman`, `apple-container`, or `openshell` runs an upfront preflight (`docker info`, `podman info --format '{{.Host.Security.Rootless}}'`, `container --version`, or `exec.LookPath`). Any missing runtime or misconfiguration exits with `exit_code = 2` (JSON `ERROR` under `--format json`).
- **Podman rootless native (`PodmanRunner`, `TRAMMEL_PODMAN_BIN` > `podman`):** automatically probes rootless mode and passes `--userns=keep-id` in rootless mode (preserving `:rw` worktree permissions) or `--user <uid>:<gid>` in rootful mode, alongside `--read-only`, `--tmpfs /tmp:rw,nosuid,nodev,exec`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `:ro` `held_out` mount, and guaranteed `kill`/`rm -f` cleanup.
- **Apple Container (`AppleContainerRunner`, `TRAMMEL_APPLE_CONTAINER_BIN` > `container`):** macOS micro-VM isolation using `container run --rm --network none --mount type=bind,...,readonly` with guaranteed `stop`/`rm -f` cleanup.
- **Hardened container invocation (`DockerRunner`):** resolves binary via `TRAMMEL_DOCKER_BIN` (Docker or Podman compatible), executes with `--rm --name trammel-<runid>-<seq>`, `--network=<network>`, `--read-only --tmpfs /tmp:rw,nosuid,nodev,exec` (allows temp scripts/compilers in `/tmp` without setuid/device nodes while keeping rootfs read-only), `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user <uid>:<gid>`, `-w <workdir>`, `-v <worktree>:<workdir>:rw`, and whitelisted `-e KEY=VAL` variables only. On timeout or `SIGINT`/`SIGTERM`, `trammel` forcefully runs `<bin> kill` and `<bin> rm -f` with an independent 5s context so no orphan container survives.
- **Host repo & `held_out` confinement:**
  - The host repository is **never** mounted inside isolated runners.
  - Any `${REPO}` placeholder in `cmd` or `env.set` is **rejected fail-closed (`exit_code = 2`)** in isolated mode; `${WORKTREE}` expands to `sandbox.workdir` (e.g., `/work`).
  - `extra_ro_mounts` entries are canonicalized (including symlinks) and rejected fail-closed if they overlap `repo`, `gates.held_out.host_dir`, or `workdir`.
  - During `held_out` only, `gates.held_out.host_dir` is bind-mounted directly read-only (`:ro`) at `<workdir>/<mount_to>` over a temporary empty mountpoint directory cleaned up immediately after the gate — held-out files are never copied onto the worktree disk and are never mounted during `static`, `frozen`, or `metrics`.

---

## Hermeticity, Advisory Static Gates, Quantitative Metrics, Tournaments & Ablations

### Advisory Static Rules (`[gates.static]`)

Both `[[gates.static.regex]]` and `[[gates.static.commands]]` accept an optional `severity = "blocking" | "advisory"` (omitting `severity` defaults to `"blocking"` and preserves the exact `contract_sha256` of existing contracts):

```toml
[[gates.static.regex]]
id = "todo-hint"
applies_to = ["**/*.go"]
forbid = '\bTODO\b'
reason = "consider resolving TODO before merge"
severity = "advisory"

[[gates.static.commands]]
id = "extra-lint"
cmd = ["golangci-lint", "run", "--out-format=sarif"]
timeout = "30s"
output_format = "sarif" # optional: "text" (default) | "sarif" (SARIF v2.1; level=error blocks unless severity="advisory", warning/note are advisory)
severity = "advisory"
```

Advisory rules run in both `--stage plan` and `--stage final`, emit diagnostic warnings (`[ADVISORY]` in human output, `"severity": "advisory"` in JSON and `--audit-log`), never trigger intra-gate fail-fast, never block `verify` or `promote`, and never insert entries into `dead_ends`.

### Hermeticity (`[gates.hermeticity]`)

```toml
[gates.hermeticity]
forbid_untracked = true
forbid_ignored_artifacts = true # optional (default false); detects new git-ignored files like __pycache__ or .pytest_cache (rule: hermeticity.ignored_artifact)
forbid_host_paths = ["~/.cache/my-app"]
```

Leaving `forbid_ignored_artifacts` absent (or `false`) preserves the exact `contract_sha256` of existing v0.1/v0.2 contracts.

### Quantitative Evolution Gates (`[gates.metrics]`)

```toml
[gates.metrics]
allow_bloat_reduction = true # accept net_loc < 0 when no metric regresses beyond max_regression

[[gates.metrics.commands]]
id = "bench-p99"
cmd = ["python3", "${WORKTREE}/scripts/bench.py"]
timeout = "60s"
json_path = "summary.p99_ms" # or parse_regex = "score=([0-9]+(?:\\.[0-9]+)?)" (exactly one required)
direction = "lower_is_better" # or "higher_is_better"
min_gain = 1.0
max_regression = 0.0
```

Each command runs on both the clean baseline (`base_sha`) and the candidate worktree; `trammel` computes oriented deltas, rejects regressions (`metrics.regression`), accepts bloat reduction when `allow_bloat_reduction = true` and `net_loc < 0`, rejects churn (`metrics.insufficient_gain`), and records per-metric results in `Verdict.metrics` and `runs.metrics_json`.

### Tournament (`trammel compare`)

Candidate specs use strict comma-separated `key=value` syntax (`label=<l>,model=<m>,harness=<h>,diff=<path>` or `branch=<ref>`):

```sh
./trammel compare \
  --contract /host/trammel.toml \
  --db /host/trammel.db \
  --task-id TASK-42 \
  --candidate label=sonnet-pi,model=claude-sonnet,harness=pi,diff=/tmp/a.patch \
  --candidate label=gemini-agy,model=gemini-pro,harness=agy,branch=cand-b \
  --format json

# Replay rankings from SQLite using --contract (or --contract-sha)
./trammel compare --from-db --contract /host/trammel.toml --db /host/trammel.db --task-id TASK-42
```

Deterministic ranking order: `PASS` > `FAIL` > `ERROR` → highest oriented metric gain → lowest `net_loc` → lowest `duration_ms` → lexicographical `label`.

### Blinded Ablations (`trammel blind-diff` & `trammel score`)

```sh
# 1. Produce anonymized diffs (cand-01.diff, ...) and host-only secret manifest
./trammel blind-diff \
  --repo /path/to/repo \
  --base main \
  --out /tmp/blinded \
  --manifest /host/manifest.json \
  C:1:branch-c1 C:2:branch-c2 C:3:branch-c3 \
  B:1:/tmp/b1.patch B:2:/tmp/b2.patch B:3:/tmp/b3.patch

# 2. Score blind-graded results against pre-registered spec (conditions ordered leanest -> most verbose)
./trammel score \
  --spec /host/prereg.json \
  --manifest /host/manifest.json \
  --results /host/graded.json \
  --format json
```

### Anti-Probing Controls (`[gates.held_out]`, `--disclosure ladder`, `trammel escalate`)

Optional anti-overfitting controls in `[gates.held_out]` (omitting them preserves the exact `contract_sha256` of existing contracts):

```toml
[gates.held_out]
host_dir = "../held_out"
mount_to = ".held_out"
disclosure = "summary"       # "opaque" | "summary" | "ladder" | "full"
max_queries_per_task = 5     # cap distinct diff_sha256 evaluations per (contract_sha256, base_sha, task_id); requires --db + --task-id
on_budget_exceeded = "block" # "block" (default, exit 2 held_out.query_budget_exceeded) | "opaque" (fallback + audit flag)
redact_rule_ids = true       # pseudonymize held_out rule IDs as ho-01, ho-02, ... in agent outputs & dead_ends (host audit log & canary keep real IDs)
```

- **Wiedmann micro-diff burst detection:** when 4+ of the last 5 distinct `held_out` queries on `(contract_sha256, base_sha, task_id)` target the exact same file set with `|net_loc_i - net_loc_{i-1}| <= 5`, `trammel` marks `probing_suspected: true` in `--audit-log` and forces agent disclosure to `opaque`.
- **`--disclosure ladder`:** seals `held_out` at `opaque` level and reveals `[gates.metrics]` candidate values/deltas only when strictly improving over `metric_high_water` (or baseline) by at least `max(min_gain, 1e-9)`; otherwise masks them as `null` with `ladder_status: "NO_IMPROVEMENT"`.
- **Positive canaries (`expect = "PASS"`) & anti-*hunk drift*:** `[[canaries]]` supports `expect = "PASS"` (valid refactorings expected to pass all gates; over-rejections report `[OVER_REJECTED]` with `exit_code = 1`) and rejects drifted canary patches at offset != 0 (`canary.hunk_drift`).

---

## Cryptographic Promotion Receipts (`in-toto Statement v1` + `DSSE Ed25519`)

Trammel signs verified `commit` and `ff-merge` promotions as standard **in-toto Statement v1** attestations wrapped in a **DSSE v1 Ed25519** envelope (`application/vnd.in-toto+json`, predicateType `https://trammel.dev/attestation/verify-promote/v1`) compatible with SLSA v1.2 / `cosign` verification pipelines, using Go stdlib cryptography only:

```sh
# 1. Generate host-only Ed25519 key pair (0600 private / 0644 public, refused inside any git repo)
./trammel keygen --out-private /host/keys/trammel.pem --out-public /host/keys/trammel.pub.pem

# 2. Promote and sign an in-toto DSSE receipt (never contains held_out details)
./trammel promote \
  --contract /host/trammel.toml \
  --diff candidate.patch \
  --db /host/trammel.db \
  --mode commit \
  --sign-key /host/keys/trammel.pem \
  --receipt-out /host/receipts/promo.intoto.json

# 3. Verify signature, PAE, statement schema, contract SHA-256, and commit presence in repo (exit 0/1/2)
./trammel receipt verify \
  --receipt /host/receipts/promo.intoto.json \
  --pub-key /host/keys/trammel.pub.pem \
  --repo /path/to/repo \
  --expect-commit <new_sha> \
  --expect-contract-sha <contract_sha256>
```

---

## Dedicated-UID Authority Daemon (`trammel authority serve`)

To close the local same-UID bash bypass without requiring containers, run Trammel under a dedicated system user (`trammel`, owning `trammel.toml`, `held_out/`, `trammel.db`, and Ed25519 signing keys with `0700`/`0600`), while coding agents run under an unprivileged user (`aidev`) talking exclusively over a Unix domain socket authenticated by kernel `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (Darwin).

For turnkey Linux `systemd` provisioning (`trammel-authority@.service`, `init-service.sh`, `exit-service.sh`, and dry-run test suite), see [deploy/systemd/README.md](deploy/systemd/README.md).

```sh
# As user `trammel` (host authority):
./trammel authority serve \
  --socket /run/trammel/authority.sock \
  --contract /etc/trammel/my-repo/trammel.toml \
  --db /var/lib/trammel/trammel.db \
  --audit-log /var/log/trammel/audit.jsonl \
  --escalations-out /var/log/trammel/escalations.jsonl \
  --sign-key /etc/trammel/keys/signing.pem \
  --allowed-uid $(id -u aidev) \
  --socket-mode 0660 \
  --allow-promote

# As user `aidev` (zero filesystem access to contract, held_out, DB, or private key):
./trammel inspect --authority-socket /run/trammel/authority.sock
./trammel verify --authority-socket /run/trammel/authority.sock --diff cand.patch --task-id T-1
./trammel dead-ends export --authority-socket /run/trammel/authority.sock --since 24h
./trammel escalate --authority-socket /run/trammel/authority.sock --reason spec_conflict --evidence-file note.txt
./trammel promote --authority-socket /run/trammel/authority.sock --diff cand.patch --receipt-out /tmp/promo.intoto.json
./trammel doctor --authority-socket /run/trammel/authority.sock
```

- Connections from any UID outside `--allowed-uid` (default: daemon EUID) are closed **before reading a single byte** and logged.
- `disclosure = "full"` is always rejected fail-closed (`authority.full_disclosure_forbidden`).
- `promote` is disabled by default (`authority.promote_disabled`) unless `--allow-promote` is explicitly passed.
- **Typed `dead-ends export` (MCP06/ASI06):** `trammel dead-ends export`, `trammel_dead_ends_export`, and `trammel://dead-ends/latest` emit only strictly typed, bounded fields (`id`, `contract_sha256`, `base_sha`, `diff_sha256`, `failed_gate`, `rule_id`, `error_code`, `files`, `occurrences`, `model`, `harness`, `task_id`, `last_seen_at`) framed as untrusted data — never raw free-text summaries or counterexamples — and support `--base-sha` and `--since` (`24h`, `7d`, RFC3339).
- **Out-of-verdicts escalations (`trammel escalate`):** allows agents to escalate `spec_conflict`, `insufficient_spec`, or `env_defect` with a bounded evidence excerpt (`<= 64 KiB` + full SHA-256) written atomically to a host JSONL file under `Flock` without touching `trammel.db`.
- **Host diagnostics & crash recovery (`trammel doctor [--reconcile]`):** runs read-only checks (`host_repo_separation`, `permissions`, `uid_isolation`, Linux `ptrace_scope`, `sandbox_runners`, `db_integrity`, `promote_in_flight`) and, with `--reconcile`, recovers orphaned `IN_FLIGHT` promotions via `promote.Reconcile`.

### Exit Codes

- `0` — `PASS` / `PROMOTED` or `READY` (`promote`) / `ESCALATED` (`escalate`) / `PASS` or `WARN` (`doctor`) / all canaries caught or passed / unknown dead-end (`dead-ends check`) / at least one `PASS` (`compare`) / `PROMOTE` or `HOLD` (`score`)
- `1` — `FAIL` / `REJECTED` (`promote`) / canary missed, mismatched, or `OVER_REJECTED` / known dead-end (`dead-ends check`) / zero `PASS` (`compare`) / `REJECT` (`score`) / one or more `FAIL` checks (`doctor`)
- `2` — `ERROR` (invalid contract, security violation, TOCTOU mismatch/drift, reconcile conflict, query budget exceeded, canary hunk drift, unavailable sandbox, malformed arguments, missing ref/replicates, unapplicable diff, infrastructure error)
