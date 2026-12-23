# trammel

`trammel` is a deterministic, out-of-sandbox judge for coding agents (Claude Code, Codex, OpenCode, Pi, Antigravity, OpenHands, CI).

It evaluates a candidate diff, branch, or working tree inside an ephemeral detached `git worktree` against a host-frozen contract (`trammel.toml`), keeps held-out tests physically separated from the workspace, enforces strict output disclosure (`opaque | summary | full`), and proves with mutation canaries (`trammel canary`) that guardrails have not silently regressed.

## Architecture & Security Invariants

- **Single static binary (`CGO_ENABLED=0`, Go ≥ 1.24)** — zero LLM calls, only `github.com/BurntSushi/toml` outside the Go stdlib.
- **Physical host / workspace separation** — `trammel.toml`, `gates.held_out.host_dir`, and `--audit-log` must reside outside the target repository (verified after canonical symlink resolution).
- **Zero in-place mutation** — resolves `base_ref` to an immutable SHA, checks out a temporary `git worktree add --detach`, applies the candidate patch cleanly (`git apply --check` + `git apply`, no 3-way merge), and always tears down the worktree (including on `SIGINT`/`SIGTERM`).
- **Filesystem confinement (`os.Root`)** — all worktree file inspection uses `os.OpenRoot(worktreeDir)` to block `../` traversal and escaping symlinks; symlinks and binary diffs are forbidden by default.
- **Sanitized process execution** — `LocalRunner` builds a minimal environment from scratch (`PATH`, disposable `HOME`/`TMPDIR`, explicit `env.passthrough`/`env.set`), isolates every command in its own Unix process group (`Setpgid: true`), kills the full process tree (`-pgid`) on timeout, and bounds `stdout`/`stderr` capture (64 KiB default).
- **Determinism & non-leakage** — strict TOML decoding (`md.Undecoded()`), RE2 stdlib regexes, canonical `contract_sha256` (contract + deterministic hash of `host_dir`), and structural redaction of `held_out` output before rendering.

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
| `trammel inspect --contract <path> [--format human\|json]` | Display `contract_sha256` and public rules without exposing `held_out` |
| `trammel verify --contract <path> (--diff <file\|-> \| --branch <ref> \| --worktree <dir>) [--repo <dir>] [--base <ref>] [--stage plan\|final] [--disclosure opaque\|summary\|full] [--format human\|json] [--keep-going] [--audit-log <host-jsonl>]` | Evaluate a candidate change (`plan`: `apply → scope → static`; `final`: `+ frozen → held_out → hermeticity`) |
| `trammel canary --contract <path> [--repo <dir>] [--base <ref>] [--format human\|json]` | Verify baseline empty diff passes, then replay all mutation canaries and require exact expected gate/rule failures |

### Exit Codes

- `0` — `PASS` (or all canaries caught)
- `1` — `FAIL` (gate rejected or canary missed / mismatched)
- `2` — `ERROR` (invalid contract, missing ref, unapplicable diff, infrastructure error)
