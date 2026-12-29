# Dedicated-UID `systemd` Deployment (`trammel-authority@.service`)

This directory provides hardened, idempotent lifecycle tooling to run `trammel authority serve` under a dedicated OS system account (`trammel`) isolated from coding agents and interactive developer shells.

## Architecture & Security Boundary

```text
  Agent / Developer (UID = $AGENT_USER, group = trammel-client)
        │  No read/write access to /etc/trammel, /var/lib/trammel, /var/log/trammel
        │  Communicates exclusively over /run/trammel/<project>.sock (0660)
        ▼  Kernel SO_PEERCRED UID check (--allowed-uid)
  trammel-authority@<project>.service (User=trammel, Group=trammel-client, UMask=0077)
        ├── /etc/trammel/<project>/trammel.toml   (trammel:trammel 0600)
        ├── /etc/trammel/<project>/held-out/      (trammel:trammel 0700/0600)
        ├── /etc/trammel/<project>/service.env    (trammel:trammel 0600)
        ├── /var/lib/trammel/trammel.db           (trammel:trammel 0600, preserved)
        ├── /var/lib/trammel/authority.pem        (trammel:trammel 0600, never overwritten)
        ├── /usr/local/share/trammel/authority.pub.pem (root:root 0644, public verification)
        ├── /var/log/trammel/<project>-audit.jsonl
        ├── /var/log/trammel/<project>-escalations.jsonl
        └── Target Git repo (granted via minimal POSIX ACLs + systemd drop-in ReadWritePaths)
```

Key properties:
- **Zero-trust client boundary:** `disclosure=full` is rejected fail-closed over the socket (`authority.full_disclosure_forbidden`), and `promote` is disabled unless `--allow-promote` is explicitly passed to `init-service.sh`.
- **`systemd` hardening:** `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectControlGroups=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `LockPersonality=yes`, `RestrictSUIDSGID=yes`, with write access scoped strictly to `/var/lib/trammel`, `/var/log/trammel`, `/run/trammel`, and the per-project `<REPO_PATH>` drop-in (`override.conf`).
- **Idempotence & data preservation:** re-running `init-service.sh` never overwrites `/var/lib/trammel/authority.pem` or `/var/lib/trammel/trammel.db`. Running `exit-service.sh` (even with `--purge-project --yes`) never deletes `trammel.db`, Ed25519 keys, or `/var/log/trammel/`.

## Prerequisites

1. **System packages:** `systemd`, `git`, `acl` (`setfacl`), `python3` (stdlib only), `sudo`.
2. **Compiled `trammel` binary:** run `make build` in the `trammel` repository (or pass `--bin /path/to/trammel`).
3. **Toolchains visible to `trammel` (in `--sandbox local` mode):**
   - Because `trammel` runs as its own system user (`HOME=/var/lib/trammel`), user-local toolchains under `~/.cargo/bin` or `~/.local/bin` are not on `trammel`'s default `PATH` and may not be readable by `trammel`.
   - Either install shared toolchains under a system directory (e.g., `/opt/rust/bin`, `/usr/local/go/bin`) and pass `--extra-path /opt/rust/bin`, **or** run gate commands in containers via `--sandbox podman` or `--sandbox docker` with `[sandbox].image` set in `trammel.toml`.
   - *Note for `--sandbox docker`:* add `trammel` to the `docker` group (`usermod -aG docker trammel`) and, because host `dockerd` mounts worktrees from the host mount namespace, override `PrivateTmp=no` (or point `TMPDIR` to a shared directory under `/var/lib/trammel/tmp`) in `/etc/systemd/system/trammel-authority@<project>.service.d/override.conf`.

## Quickstart

### 1. Preview with `--dry-run` (no `sudo` required)

```bash
./deploy/systemd/init-service.sh \
  --project vein-engine \
  --contract ~/.config/trammel/vein-engine/trammel.toml \
  --dry-run
```

### 2. Provision and start a project instance

```bash
# Default (verify/inspect/dead-ends/escalate enabled; promote disabled):
sudo ./deploy/systemd/init-service.sh \
  --project vein-engine \
  --contract ~/.config/trammel/vein-engine/trammel.toml \
  --extra-path /opt/rust/bin

# With signed promotion enabled:
sudo ./deploy/systemd/init-service.sh \
  --project vein-engine \
  --contract ~/.config/trammel/vein-engine/trammel.toml \
  --allow-promote

# Refresh contract & held-out suite later without touching keys or DB:
sudo ./deploy/systemd/init-service.sh \
  --project vein-engine \
  --contract ~/.config/trammel/vein-engine/trammel.toml \
  --sync-contract

# Upgrade /usr/local/bin/trammel after rebuilding:
sudo ./deploy/systemd/init-service.sh \
  --project vein-engine \
  --bin ./trammel \
  --upgrade-bin
```

If your interactive shell was opened before being added to `trammel-client`, reload group membership:

```bash
newgrp trammel-client
```

### 3. Client usage (as unprivileged developer / coding agent)

```bash
trammel doctor   --authority-socket /run/trammel/vein-engine.sock
trammel inspect  --authority-socket /run/trammel/vein-engine.sock
trammel verify   --authority-socket /run/trammel/vein-engine.sock --diff cand.patch --task-id T-1
trammel dead-ends export --authority-socket /run/trammel/vein-engine.sock --since 24h
trammel escalate --authority-socket /run/trammel/vein-engine.sock --reason insufficient_spec --evidence-file note.txt
trammel promote  --authority-socket /run/trammel/vein-engine.sock --diff cand.patch \
  --expect-base-sha "$(git rev-parse HEAD)" --mode commit --receipt-out /tmp/promo.intoto.json

# Verify DSSE Ed25519 receipt using the world-readable public key:
trammel receipt verify \
  --receipt /tmp/promo.intoto.json \
  --pub-key /usr/local/share/trammel/authority.pub.pem \
  --repo /path/to/vein-engine
```

### 4. Stop, disable, or clean up an instance

```bash
# Clean stop (SIGTERM, verifies socket unlink & git worktree list):
sudo ./deploy/systemd/exit-service.sh --project vein-engine

# Stop and disable boot autostart:
sudo ./deploy/systemd/exit-service.sh --project vein-engine --disable

# Stop all active instances:
sudo ./deploy/systemd/exit-service.sh --all

# Revoke repo ACLs and purge per-project config & drop-in (preserves trammel.db & keys):
sudo ./deploy/systemd/exit-service.sh \
  --project vein-engine \
  --revoke-acl \
  --purge-project \
  --yes
```

## Notes on Coding Agents (Pi, Claude Code, Codex, MCP)

- **CLI / tool-calling agents (Pi, bash tools):** point the agent strictly to `--authority-socket /run/trammel/<project>.sock`. Never expose `/etc/trammel/`, `/var/lib/trammel/`, or `/var/log/trammel/` to the agent environment.
- **MCP (`trammel mcp serve --readonly --authority-socket`):** run the read-only MCP server directly under the unprivileged agent UID, connected exclusively to `/run/trammel/<project>.sock` (no filesystem access to `/etc/trammel/` or `/var/lib/trammel/trammel.db`, authenticated via kernel `SO_PEERCRED`):

```json
{
  "mcpServers": {
    "trammel": {
      "command": "/usr/local/bin/trammel",
      "args": [
        "mcp", "serve",
        "--readonly",
        "--authority-socket", "/run/trammel/<project>.sock",
        "--mcp-audit-log", "/home/aidev/.local/state/trammel/<project>-mcp-audit.jsonl",
        "--transport", "stdio"
      ]
    }
  }
}
```

Ensure `--mcp-audit-log` resides strictly outside the target Git repository (for example under the agent user's `~/.local/state/trammel/`).

## Automated Validation (No `sudo` Required)

```bash
./deploy/systemd/test_scripts.sh
```
