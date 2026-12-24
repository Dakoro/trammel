# trammel

`trammel` is a deterministic, out-of-sandbox judge for coding agents (Claude Code, Codex, OpenCode, Pi, Antigravity, OpenHands, CI).

It evaluates candidate diffs, branches, or working trees inside ephemeral detached `git worktree`s against a host-frozen contract (`trammel.toml`), keeps held-out tests and SQLite telemetry physically separated from the workspace, enforces strict output disclosure (`opaque | summary | full`), tracks dead-ends, compares models/harnesses deterministically, supports blinded ablation studies, and proves with mutation canaries (`trammel canary`) that guardrails have not silently regressed.

## Architecture & Security Invariants

- **Single static binary (`CGO_ENABLED=0`, Go ≥ 1.24)** — zero LLM calls, only 2 direct external dependencies (`github.com/BurntSushi/toml` and pure-Go `modernc.org/sqlite`).
- **Physical host / workspace separation (fail-closed, `exit_code = 2`)** — `trammel.toml`, `gates.held_out.host_dir`, `--audit-log`, `--db`, and `blind-diff --manifest` must reside outside the target repository (and `--manifest` outside `--out`), verified after canonical symlink resolution including dangling symlinks.
- **Zero in-place mutation** — resolves `base_ref` to an immutable SHA (`LC_ALL=C`, `GIT_TERMINAL_PROMPT=0`), checks out a temporary `git worktree add --detach`, applies the candidate patch cleanly (`git apply --check` + `git apply`, no 3-way merge), and always tears down the worktree (including on `SIGINT`/`SIGTERM`).
- **Filesystem confinement (`os.Root`)** — all worktree file inspection uses `os.OpenRoot(worktreeDir)` to block `../` traversal and escaping symlinks; symlinks and binary diffs are forbidden by default.
- **Sanitized process execution** — `LocalRunner` builds a minimal environment from scratch (`PATH`, disposable `HOME`/`TMPDIR`, explicit `env.passthrough`/`env.set`), isolates every command in its own Unix process group (`Setpgid: true`), kills the full process tree (`-pgid`) on timeout, and bounds `stdout`/`stderr` capture (64 KiB default).
- **Determinism & non-leakage** — strict TOML decoding (`md.Undecoded()`), RE2 stdlib regexes, portable `${REPO}` / `${WORKTREE}` placeholders expanded only at execution time (after `contract_sha256` computation), structural redaction of `held_out` output across `verify`, `dead-ends`, and `compare`, and guaranteed JSON `ERROR` payloads on `exit_code = 2` whenever `--format json` is requested.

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
| `trammel inspect --contract <path> [--repo <dir>] [--base <ref>] [--format human\|json]` | Display `contract_sha256` and public rules without exposing `held_out` |
| `trammel verify --contract <path> (--diff <file\|-> \| --branch <ref> \| --worktree <dir>) [--repo <dir>] [--base <ref>] [--stage plan\|final] [--disclosure opaque\|summary\|full] [--format human\|json] [--keep-going] [--audit-log <host-jsonl>] [--db <host-sqlite>] [--model <m>] [--harness <h>] [--task-id <id>] [--label <l>]` | Evaluate a candidate change (`plan`: `apply → scope → static`; `final`: `+ frozen → held_out → [metrics] → hermeticity`), optionally recording full/redacted verdicts and dead-ends in host SQLite |
| `trammel canary --contract <path> [--repo <dir>] [--base <ref>] [--jobs N] [--only name,...] [--skip-baseline] [--no-progress] [--db <host-sqlite>] [--no-baseline-cache] [--format human\|json]` | Verify baseline empty diff passes (caching `PASS` per `(contract_sha256, base_sha)` when `--db` is set), then replay mutation canaries concurrently |
| `trammel dead-ends [--db <host-sqlite>] [--format human\|json] (list \| show <id> \| check \| export)` | Inspect, pre-check (`exit 1` on known dead-end without creating a worktree), or export (`json\|markdown`) previously failed approaches without leaking `held_out` details |
| `trammel compare --contract <path> --db <host-sqlite> --task-id <id> --candidate <spec> [...] [--repo <dir>] [--base <ref>] [--disclosure opaque\|summary\|full] [--jobs N] [--format human\|json]` | Run a parallel multi-model / multi-harness tournament on the same `(contract_sha256, base_sha)`, persist runs & dead-ends, and rank candidates deterministically |
| `trammel compare --db <host-sqlite> --from-db --contract-sha <sha> [--base-sha <sha>] [--task-id <id>] [--format human\|json]` | Rank previously recorded runs directly from SQLite without re-executing |
| `trammel blind-diff --repo <dir> --base <ref> --out <dir> --manifest <host-manifest.json> [--seed N] [--format human\|json] <condition:replicate:ref_or_diff> ...` | Extract, strip identifying headers, shuffle, and write anonymized `cand-XX.diff` files while keeping the secret mapping strictly outside `--repo` and `--out` |
| `trammel score --spec <prereg.json> --manifest <host-manifest.json> --results <graded.json> [--format human\|json]` | Deterministically score blind-graded ablation replicates, disqualify leaked entries, prune broader conditions lacking median gain or regressing probes, and emit `PROMOTE`, `HOLD`, or `REJECT` |

### Quantitative Evolution Gates (`[gates.metrics]`)

Contracts (`schema_version = 1`) accept an optional `[gates.metrics]` block executed in `--stage final` after `held_out` and before `hermeticity`:

```toml
[gates.metrics]
allow_bloat_reduction = true # accept net_loc < 0 when no metric regresses beyond max_regression

[[gates.metrics.commands]]
id = "bench-p99"
cmd = ["${REPO}/.venv/bin/python", "${WORKTREE}/scripts/bench.py"]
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

- `0` — `PASS` / all canaries caught / unknown dead-end (`dead-ends check`) / at least one `PASS` (`compare`) / `PROMOTE` or `HOLD` (`score`)
- `1` — `FAIL` / canary missed or mismatched / known dead-end (`dead-ends check`) / zero `PASS` (`compare`) / `REJECT` (`score`)
- `2` — `ERROR` (invalid contract, security violation, malformed arguments, missing ref/replicates, unapplicable diff, infrastructure error)
