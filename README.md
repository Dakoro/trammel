# trammel

`trammel` is a deterministic, out-of-sandbox judge for coding agents (Claude Code, Codex, OpenCode, Pi, Antigravity, OpenHands, CI).

It evaluates candidate diffs, branches, or working trees inside ephemeral detached `git worktree`s (locally or inside hardened `docker` / `openshell` sandboxes) against a host-frozen contract (`trammel.toml`), keeps held-out tests and SQLite telemetry physically separated from the workspace, enforces strict output disclosure (`opaque | summary | full`), tracks dead-ends, compares models/harnesses deterministically, supports blinded ablation studies, promotes verified changes atomically with anti-TOCTOU guarantees, exposes a read-only MCP server over `stdio`, and proves with mutation canaries (`trammel canary`) that guardrails have not silently regressed.

## Architecture & Security Invariants

- **Single static binary (`CGO_ENABLED=0`, Go ≥ 1.24)** — zero LLM calls, strictly 3 direct external dependencies (`github.com/BurntSushi/toml`, pure-Go `modernc.org/sqlite`, and `github.com/modelcontextprotocol/go-sdk`).
- **Physical host / workspace separation (fail-closed, `exit_code = 2`)** — `trammel.toml`, `gates.held_out.host_dir`, `--audit-log`, `--db`, and `blind-diff --manifest` must reside outside the target repository (and `--manifest` outside `--out`), verified after canonical symlink resolution including dangling symlinks.
- **Zero in-place mutation during verification** — resolves `base_ref` to an immutable SHA (`LC_ALL=C`, `GIT_TERMINAL_PROMPT=0`), checks out a temporary `git worktree add --detach`, applies the candidate patch cleanly (`git apply --check` + `git apply`, no 3-way merge), and always tears down the worktree (including on `SIGINT`/`SIGTERM`).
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
| `trammel inspect --contract <path> [--repo <dir>] [--base <ref>] [--format human\|json]` | Display `contract_sha256` and public rules (including `[sandbox]` if configured and `held_out.command_count` only) without exposing `held_out` |
| `trammel verify --contract <path> (--diff <file\|-> \| --branch <ref> \| --worktree <dir>) [--repo <dir>] [--base <ref>] [--stage plan\|final] [--disclosure opaque\|summary\|full] [--sandbox local\|docker\|openshell] [--format human\|json] [--keep-going] [--audit-log <host-jsonl>] [--db <host-sqlite>] [--model <m>] [--harness <h>] [--task-id <id>] [--label <l>]` | Evaluate a candidate change (`plan`: `apply → scope → static`; `final`: `+ frozen → held_out → [metrics] → hermeticity`), optionally recording verdicts, raw diffs (`run_diffs`), and dead-ends in host SQLite |
| `trammel canary --contract <path> [--repo <dir>] [--base <ref>] [--sandbox local\|docker\|openshell] [--jobs N] [--only name,...] [--skip-baseline] [--no-progress] [--db <host-sqlite>] [--no-baseline-cache] [--format human\|json]` | Verify baseline empty diff passes (caching `PASS` per `(contract_sha256, base_sha)` when `--db` is set), then replay mutation canaries concurrently |
| `trammel dead-ends [--db <host-sqlite>] [--format human\|json] (list \| show <id> \| check \| export)` | Inspect, pre-check (`exit 1` on known dead-end without creating a worktree), or export (`json\|markdown`) previously failed approaches without leaking `held_out` details |
| `trammel compare --contract <path> --db <host-sqlite> --task-id <id> --candidate <spec> [...] [--repo <dir>] [--base <ref>] [--disclosure opaque\|summary\|full] [--sandbox local\|docker\|openshell] [--jobs N] [--format human\|json]` | Run a parallel multi-model / multi-harness tournament on the same `(contract_sha256, base_sha)`, persist runs, `run_diffs`, and dead-ends, and rank candidates deterministically |
| `trammel compare --db <host-sqlite> --from-db (--contract <path> \| --contract-sha <sha>) [--base-sha <sha>] [--task-id <id>] [--format human\|json]` | Rank previously recorded runs directly from SQLite (`redacted_verdict_json` only) without re-executing |
| `trammel promote --contract <path> (--diff <file\|-> \| --branch <ref> \| --run-id <id>) [--repo <dir>] [--target-branch <branch>] [--expect-base-sha <sha>] [--expect-contract-sha <sha>] [--db <host-sqlite>] [--mode apply\|commit\|ff-merge] [--commit-message <msg>] [--disclosure opaque\|summary\|full] [--sandbox local\|docker\|openshell] [--dry-run] [--format human\|json]` | Atomically verify (`--stage final`) and promote a verified candidate onto the target repository with cross-process locking, anti-TOCTOU re-checks, guaranteed rollback, and audit trailers |
| `trammel mcp serve --readonly --contract <path> [--db <host-sqlite>] [--repo <dir>] [--transport stdio]` | Serve a strictly read-only MCP server over `stdio` exposing public contract inspection, sanitized dead-end tools, redacted compare rankings, and resources |
| `trammel blind-diff --repo <dir> --base <ref> --out <dir> --manifest <host-manifest.json> [--seed N] [--format human\|json] <condition:replicate:ref_or_diff> ...` | Extract, strip identifying headers, shuffle, and write anonymized `cand-XX.diff` files while keeping the secret mapping strictly outside `--repo` and `--out` |
| `trammel score --spec <prereg.json> --manifest <host-manifest.json> --results <graded.json> [--format human\|json]` | Deterministically score blind-graded ablation replicates, disqualify leaked entries, prune broader conditions lacking median gain or regressing probes, and emit `PROMOTE`, `HOLD`, or `REJECT` |

---

## Atomic Anti-TOCTOU Promotion (`trammel promote`)

`trammel promote` enforces a strict 4-phase sequence (`precheck → verify → lock → apply`) so no stale verification, dirty working tree, branch mismatch, or concurrent contract/`held_out` edit can slip past the judge:

1. **Precheck (`exit_code = 2`)** — validates single source (`--diff`, `--branch`, or `--run-id` loaded autonomously from SQLite `run_diffs`), verifies `--db` and `held_out.host_dir` reside outside `repo`, checks that `repo` is strictly clean (`git status --porcelain` empty, no `MERGE_HEAD`/`rebase-merge`/`rebase-apply`/`CHERRY_PICK_HEAD`), checks `--target-branch` matches checked-out `HEAD` (never implicit `git checkout`), verifies `--expect-base-sha` / `--expect-contract-sha` (`promote.toctou_mismatch`), and pins the candidate diff bytes (and `branch_sha` for `ff-merge`) in memory.
2. **Fresh verification (`verify --stage final`)** — always re-runs the full `final` pipeline in an ephemeral worktree pinned on `(base_sha, diff)`. Past `PASS` verdicts never bypass this step. On `FAIL`, records in SQLite (`runs`, `run_diffs`, `dead_ends`, `promotions` as `REJECTED`), leaves the repo untouched, and returns `exit_code = 1` with disclosure-filtered output.
3. **Exclusive cross-process lock & anti-TOCTOU re-check (`syscall.Flock`)** — acquires an exclusive lock on `<lock_dir>/<sha256(realRepoPath)>.lock` (`lock_dir` = parent of `--db`, or `$TMPDIR/trammel-locks`) and re-verifies under lock that `HEAD == base_sha`, `--target-branch` is unchanged, `repo` is still strictly clean, and a full reload of `trammel.toml` + `held_out` tree produces the exact same `contract_sha256`. Any drift aborts cleanly with `exit_code = 2` (`promote.toctou_drift`).
4. **Atomic application & rollback (under lock):**
   - `--dry-run` — reports `READY` (`exit_code = 0`) without modifying the repository.
   - `--mode apply` — `git apply --check` then `git apply`.
   - `--mode commit` (default) — `git apply --index` then `git commit` with `--commit-message` (or default `trammel promote: <contract> (<diff_sha12>)`) and mandatory Git trailers:
     ```text
     Trammel-Contract-SHA256: <contract_sha256>
     Trammel-Base-SHA: <base_sha>
     Trammel-Diff-SHA256: <diff_sha256>
     ```
     If `git commit` fails after `git apply --index`, `trammel` immediately rolls back via `git reset --hard <base_sha>`.
   - `--mode ff-merge` (`--branch` only) — `git merge --ff-only <pinned_branch_sha>`.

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
- When `--db` is supplied, `trammel` validates host/repo separation and opens SQLite with `?mode=ro` + `PRAGMA query_only = ON;` (never creates a missing DB file, never runs migrations or writes).
- No tool or resource can access `gates.held_out.host_dir`, held-out commands, or raw `runs.verdict_json`.

### Exposed Tools (all annotated `readOnlyHint: true`)

| Tool | Description |
| --- | --- |
| `trammel_inspect` | Public non-leaking contract view identical to `trammel inspect --format json` |
| `trammel_dead_ends_list` | Filter sanitized dead-ends (`contract_sha`, `model`, `harness`, `gate`, `task_id`, `limit`) |
| `trammel_dead_ends_check` | In-memory dead-end check (`diff`, optional `base_ref` resolved read-only via `git rev-parse`, zero worktrees) returning `{known, dead_end?}` |
| `trammel_dead_ends_export` | Export sanitized dead-end brief (`contract_sha`, `task_id`, `format`: `markdown\|json`) |
| `trammel_compare_summary` | Read-only `--from-db` ranking computed strictly from `redacted_verdict_json` |

### Exposed Resources

- `trammel://contract/public` (`application/json`) — public contract inspection view.
- `trammel://dead-ends/latest` (`text/markdown`) — markdown brief of the latest 20 dead-ends for the active contract.

### Example Client Configuration (`stdio`)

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

## Isolated Runners (`[sandbox]` & `--sandbox local|docker|openshell`)

Contracts (`schema_version = 1`) accept an optional `[sandbox]` block (omitting `[sandbox]` preserves the exact `contract_sha256` of existing v0.1/v0.2 contracts):

```toml
[sandbox]
driver = "docker"           # "local" (default) | "docker" | "openshell"
image = "python:3.12-slim"  # required when driver == "docker"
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

- **Zero silent fallback:** requesting `docker` or `openshell` (via `[sandbox].driver` or CLI `--sandbox` on `verify`, `canary`, `compare`, or `promote`) runs an upfront preflight (`<docker_bin> info` or `exec.LookPath`). If the runtime/daemon is missing or misconfigured (e.g., `--sandbox docker` without `[sandbox].image`), `trammel` exits with `exit_code = 2` (JSON `ERROR` under `--format json`).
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
cmd = ["golangci-lint", "run"]
timeout = "30s"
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

### Exit Codes

- `0` — `PASS` / `PROMOTED` or `READY` (`promote`) / all canaries caught / unknown dead-end (`dead-ends check`) / at least one `PASS` (`compare`) / `PROMOTE` or `HOLD` (`score`)
- `1` — `FAIL` / `REJECTED` (`promote`) / canary missed or mismatched / known dead-end (`dead-ends check`) / zero `PASS` (`compare`) / `REJECT` (`score`)
- `2` — `ERROR` (invalid contract, security violation, TOCTOU mismatch/drift, unavailable sandbox, malformed arguments, missing ref/replicates, unapplicable diff, infrastructure error)
