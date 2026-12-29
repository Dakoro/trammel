#!/usr/bin/env bash
# Provision and start a dedicated-UID trammel-authority@<project>.service instance.
set -euo pipefail
umask 0077

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT_DEFAULT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly UNIT_SRC="${SCRIPT_DIR}/trammel-authority@.service"
readonly BIN_DEST="/usr/local/bin/trammel"
readonly SHARE_DIR="/usr/local/share/trammel"
readonly ETC_BASE="/etc/trammel"
readonly VAR_LIB_DIR="/var/lib/trammel"
readonly VAR_LOG_DIR="/var/log/trammel"
readonly RUN_DIR="/run/trammel"
readonly SYSTEMD_DIR="/etc/systemd/system"
readonly PRIV_KEY="${VAR_LIB_DIR}/authority.pem"
readonly PUB_KEY_VAR="${VAR_LIB_DIR}/authority.pub.pem"
readonly PUB_KEY_SHARE="${SHARE_DIR}/authority.pub.pem"
readonly DB_PATH="${VAR_LIB_DIR}/trammel.db"
readonly TRAMMEL_USER="trammel"
readonly CLIENT_GROUP="trammel-client"
readonly DEFAULT_BASE_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

PROJECT=""
CONTRACT_SRC=""
SYNC_CONTRACT=0
REPO_OPT=""
AGENT_USER=""
BIN_SRC=""
UPGRADE_BIN=0
SANDBOX_MODE="local"
ALLOW_PROMOTE=0
EXTRA_PATH=""
SKIP_CANARY=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage:
  sudo ./deploy/systemd/init-service.sh --project <name> [options]

Options:
  --project <name>          Nom du projet (obligatoire, ex. vein-engine)
  --contract <path>         Chemin source du trammel.toml (obligatoire au 1er init ou avec --sync-contract)
  --sync-contract           Re-copie le contrat source et son held-out vers /etc/trammel/<project>/
  --repo <dir>              Chemin du dépôt Git cible (déduit de trammel.toml si omis)
  --agent-user <user>       Utilisateur autorisé sur le socket (défaut: $SUDO_USER)
  --bin <path>              Binaire trammel source à installer dans /usr/local/bin/trammel
                            (défaut: <repo-trammel>/trammel si présent)
  --upgrade-bin             Force la réinstallation de /usr/local/bin/trammel depuis --bin
  --sandbox <mode>          local|docker|podman|openshell (défaut: local)
  --allow-promote           Active --allow-promote sur le démon (désactivé par défaut)
  --extra-path <dirs>       Chemins supplémentaires ajoutés au PATH du service (ex. /opt/rust/bin)
  --skip-canary             Ne lance pas l'amorçage trammel canary avant démarrage
  --dry-run                 Affiche le plan complet et les commandes sans modifier le système
  -h, --help                Affiche l'aide
EOF
}

log() {
  printf '[init-service] %s\n' "$*"
}

warn() {
  printf '[init-service] WARN: %s\n' "$*" >&2
}

die() {
  printf '[init-service] ERROR: %s\n' "$*" >&2
  exit 2
}

require_arg() {
  local opt="$1"
  local remaining="$2"
  if [[ "$remaining" -lt 2 ]]; then
    die "option '${opt}' requires a value"
  fi
}

format_cmd() {
  local out=""
  local arg
  for arg in "$@"; do
    out+="$(printf '%q ' "$arg")"
  done
  printf '%s' "${out% }"
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$(format_cmd "$@")"
    return 0
  fi
  "$@"
}

run_as_trammel() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] (cd /var/lib/trammel && sudo -H -u trammel %s)\n' "$(format_cmd "$@")"
    return 0
  fi
  (cd /var/lib/trammel && sudo -H -u trammel "$@")
}

run_as_agent() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] (cd /tmp && sudo -H -u %q %s)\n' "$AGENT_USER" "$(format_cmd "$@")"
    return 0
  fi
  (cd /tmp && sudo -H -u "$AGENT_USER" "$@")
}

run_as_agent_client() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] (cd /tmp && sudo -H -u %q -g trammel-client %s)\n' "$AGENT_USER" "$(format_cmd "$@")"
    return 0
  fi
  (cd /tmp && sudo -H -u "$AGENT_USER" -g trammel-client "$@")
}

write_file_strict() {
  local dest="$1"
  local owner="$2"
  local mode="$3"
  local content="$4"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] write %s (owner=%s mode=%s)\n' "$dest" "$owner" "$mode"
    while IFS= read -r line; do
      printf '[dry-run]   | %s\n' "$line"
    done <<< "$content"
    return 0
  fi

  local tmp
  tmp="$(mktemp "${dest}.tmp.XXXXXX")"
  printf '%s\n' "$content" > "$tmp"
  chown "$owner" "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$dest"
}

validate_project_name() {
  local name="$1"
  if [[ -z "$name" ]]; then
    die "--project <name> is required"
  fi
  if [[ "$name" == *..* ]] || [[ ! "$name" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]]; then
    die "invalid project name '${name}': must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ and not contain '..'"
  fi
}

validate_sandbox_mode() {
  local mode="$1"
  case "$mode" in
    local|docker|podman|openshell)
      return 0
      ;;
    *)
      die "invalid --sandbox '${mode}': expected one of local|docker|podman|openshell"
      ;;
  esac
}

validate_extra_path() {
  local p="$1"
  if [[ -z "$p" ]]; then
    return 0
  fi
  if [[ "$p" =~ [[:space:]\"\'\`\$\\] ]]; then
    die "invalid --extra-path '${p}': whitespace, quotes, and shell metacharacters are forbidden"
  fi
}

# Parse top-level `repo` and `[gates.held_out].host_dir` from a trammel.toml file
# using Python 3 stdlib only. Prints two lines: repo path, then resolved host_dir.
parse_contract_fields() {
  local toml_path="$1"
  python3 - "$toml_path" <<'PY'
import os
import re
import sys

path = os.path.abspath(sys.argv[1])
base_dir = os.path.dirname(path)
raw = open(path, "r", encoding="utf-8").read()

repo = ""
host_dir = ""

try:
    import tomllib  # Python 3.11+
    data = tomllib.loads(raw)
    if isinstance(data.get("repo"), str):
        repo = data["repo"]
    gates = data.get("gates")
    if isinstance(gates, dict):
        ho = gates.get("held_out")
        if isinstance(ho, dict) and isinstance(ho.get("host_dir"), str):
            host_dir = ho["host_dir"]
except ModuleNotFoundError:
    section = ""
    kv_re = re.compile(r'^\s*([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"\s*(?:#.*)?$')
    sec_re = re.compile(r'^\s*\[([^\]]+)\]\s*(?:#.*)?$')
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        msec = sec_re.match(s)
        if msec:
            section = msec.group(1).strip()
            continue
        mkv = kv_re.match(line)
        if not mkv:
            continue
        k, v = mkv.group(1), mkv.group(2)
        if section == "" and k == "repo":
            repo = v
        elif section == "gates.held_out" and k == "host_dir":
            host_dir = v

if host_dir and not os.path.isabs(host_dir):
    host_dir = os.path.normpath(os.path.join(base_dir, host_dir))

if "\n" in repo or "\n" in host_dir:
    sys.stderr.write("contract paths must not contain newlines\n")
    sys.exit(2)

print(repo)
print(host_dir)
PY
}

# Rewrite ONLY `host_dir = ...` inside `[gates.held_out]` in a copied trammel.toml.
rewrite_contract_host_dir() {
  local toml_path="$1"
  local new_host_dir="$2"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] rewrite [gates.held_out].host_dir = %q in %s\n' "$new_host_dir" "$toml_path"
    return 0
  fi

  python3 - "$toml_path" "$new_host_dir" <<'PY'
import re
import sys

toml_path, new_dir = sys.argv[1], sys.argv[2]
lines = open(toml_path, "r", encoding="utf-8").read().splitlines(keepends=True)

in_held_out = False
replaced = False
sec_re = re.compile(r'^\s*\[([^\]]+)\]\s*(?:#.*)?$')
host_dir_re = re.compile(r'^(\s*host_dir\s*=\s*)(?:"[^"]*"|\'[^\']*\')(\s*(?:#.*)?\r?\n?)$')

out = []
for line in lines:
    msec = sec_re.match(line)
    if msec:
        in_held_out = (msec.group(1).strip() == "gates.held_out")
        out.append(line)
        continue
    if in_held_out and not replaced:
        m = host_dir_re.match(line)
        if m:
            escaped = new_dir.replace("\\", "\\\\").replace('"', '\\"')
            out.append(f'{m.group(1)}"{escaped}"{m.group(2)}')
            replaced = True
            continue
    out.append(line)

if not replaced:
    sys.stderr.write(f"failed to locate host_dir under [gates.held_out] in {toml_path}\n")
    sys.exit(2)

with open(toml_path, "w", encoding="utf-8") as fh:
    fh.writelines(out)
PY
}

require_tool() {
  local tool="$1"
  if ! command -v "$tool" >/dev/null 2>&1; then
    die "required command '${tool}' not found in PATH"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --project)
        require_arg "$1" "$#"
        PROJECT="$2"
        shift 2
        ;;
      --contract)
        require_arg "$1" "$#"
        CONTRACT_SRC="$2"
        shift 2
        ;;
      --sync-contract)
        SYNC_CONTRACT=1
        shift
        ;;
      --repo)
        require_arg "$1" "$#"
        REPO_OPT="$2"
        shift 2
        ;;
      --agent-user)
        require_arg "$1" "$#"
        AGENT_USER="$2"
        shift 2
        ;;
      --bin)
        require_arg "$1" "$#"
        BIN_SRC="$2"
        shift 2
        ;;
      --upgrade-bin)
        UPGRADE_BIN=1
        shift
        ;;
      --sandbox)
        require_arg "$1" "$#"
        SANDBOX_MODE="$2"
        shift 2
        ;;
      --allow-promote)
        ALLOW_PROMOTE=1
        shift
        ;;
      --extra-path)
        require_arg "$1" "$#"
        EXTRA_PATH="$2"
        shift 2
        ;;
      --skip-canary)
        SKIP_CANARY=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown option or unexpected argument: '$1' (see --help)"
        ;;
    esac
  done
}

apply_parent_traversal_acls() {
  local repo_path="$1"
  local cur
  cur="$(dirname "$repo_path")"
  local parents=()
  while [[ "$cur" != "/" && "$cur" != "." ]]; do
    parents=("$cur" "${parents[@]}")
    cur="$(dirname "$cur")"
  done
  local dir
  for dir in "${parents[@]}"; do
    run_cmd setfacl -m "u:${TRAMMEL_USER}:x" "$dir"
  done
}

main() {
  parse_args "$@"

  # 1. Fail-closed validation
  validate_project_name "$PROJECT"
  validate_sandbox_mode "$SANDBOX_MODE"
  validate_extra_path "$EXTRA_PATH"

  if [[ ! -f "$UNIT_SRC" ]]; then
    die "systemd unit template not found at '${UNIT_SRC}'"
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    if [[ "${EUID}" -ne 0 ]]; then
      die "this script must be run as root (use sudo), or pass --dry-run to preview"
    fi
    require_tool systemctl
    require_tool git
    require_tool setfacl
    require_tool python3
    require_tool sudo
  else
    require_tool git
    require_tool python3
  fi

  if [[ -z "$AGENT_USER" ]]; then
    if [[ -n "${SUDO_USER:-}" ]]; then
      AGENT_USER="${SUDO_USER}"
    elif [[ "$DRY_RUN" -eq 1 ]]; then
      AGENT_USER="$(id -un)"
    else
      die "cannot determine agent user (SUDO_USER is empty); pass --agent-user <user>"
    fi
  fi

  if [[ "$AGENT_USER" == "root" || "$AGENT_USER" == "$TRAMMEL_USER" ]]; then
    die "--agent-user cannot be 'root' or '${TRAMMEL_USER}' (got '${AGENT_USER}')"
  fi

  local agent_uid
  if ! agent_uid="$(id -u "$AGENT_USER" 2>/dev/null)"; then
    die "agent user '${AGENT_USER}' does not exist"
  fi
  if [[ "$agent_uid" -eq 0 ]]; then
    die "agent user '${AGENT_USER}' resolves to UID 0 (forbidden)"
  fi

  if [[ -z "$BIN_SRC" && -x "${REPO_ROOT_DEFAULT}/trammel" ]]; then
    BIN_SRC="${REPO_ROOT_DEFAULT}/trammel"
  fi

  local project_etc="${ETC_BASE}/${PROJECT}"
  local dest_contract="${project_etc}/trammel.toml"
  local dest_heldout="${project_etc}/held-out"
  local service_env="${project_etc}/service.env"
  local unit_name="trammel-authority@${PROJECT}.service"
  local dropin_dir="${SYSTEMD_DIR}/${unit_name}.d"
  local dropin_file="${dropin_dir}/override.conf"
  local sock_path="${RUN_DIR}/${PROJECT}.sock"

  log "Target project: ${PROJECT} (agent=${AGENT_USER}, uid=${agent_uid}, sandbox=${SANDBOX_MODE}, allow_promote=${ALLOW_PROMOTE}, dry_run=${DRY_RUN})"

  # 2. Dedicated system user, client group, immutable binary, and host directories
  log "Step 2/7: Ensuring system account '${TRAMMEL_USER}', group '${CLIENT_GROUP}', binary, and directories"
  if id -u "$TRAMMEL_USER" >/dev/null 2>&1; then
    log "User '${TRAMMEL_USER}' already exists (preserving)"
  else
    run_cmd useradd --system --home-dir "$VAR_LIB_DIR" --create-home --shell /usr/sbin/nologin --user-group "$TRAMMEL_USER"
  fi

  if getent group "$CLIENT_GROUP" >/dev/null 2>&1; then
    log "Group '${CLIENT_GROUP}' already exists (preserving)"
  else
    run_cmd groupadd --system "$CLIENT_GROUP"
  fi

  if id -nG "$AGENT_USER" | tr ' ' '\n' | grep -qx "$CLIENT_GROUP"; then
    log "User '${AGENT_USER}' is already a member of '${CLIENT_GROUP}'"
  else
    run_cmd usermod -aG "$CLIENT_GROUP" "$AGENT_USER"
  fi

  if [[ ! -x "$BIN_DEST" || "$UPGRADE_BIN" -eq 1 ]]; then
    if [[ -z "$BIN_SRC" || ! -x "$BIN_SRC" ]]; then
      die "trammel binary missing at '${BIN_DEST}' (or --upgrade-bin requested) and source --bin '${BIN_SRC:-<none>}' is not executable"
    fi
    run_cmd install -o root -g root -m 0755 "$BIN_SRC" "$BIN_DEST"
  else
    log "Binary '${BIN_DEST}' already installed (use --upgrade-bin to replace)"
  fi
  run_cmd "$BIN_DEST" version

  run_cmd install -d -o "$TRAMMEL_USER" -g "$TRAMMEL_USER" -m 0700 "$ETC_BASE" "$VAR_LIB_DIR" "$VAR_LOG_DIR"
  run_cmd install -d -o root -g root -m 0755 "$SHARE_DIR"

  # 3. Ed25519 attestation keys (never overwrite existing private key)
  log "Step 3/7: Ensuring Ed25519 attestation key pair (never overwriting existing key)"
  if [[ "$DRY_RUN" -eq 1 || ! -f "$PRIV_KEY" ]]; then
    if [[ -f "$PRIV_KEY" ]]; then
      log "Existing private key '${PRIV_KEY}' detected (preserving)"
    else
      run_as_trammel "$BIN_DEST" keygen --out-private "$PRIV_KEY" --out-public "$PUB_KEY_VAR"
    fi
  else
    log "Existing private key '${PRIV_KEY}' detected (preserving; never overwritten)"
  fi
  run_cmd install -o root -g root -m 0644 "$PUB_KEY_VAR" "$PUB_KEY_SHARE"

  # 4. Provision contract & held-out suite
  log "Step 4/7: Provisioning contract and held-out suite under ${project_etc}"
  local need_provision=0
  if [[ "$SYNC_CONTRACT" -eq 1 ]]; then
    need_provision=1
  elif [[ "$DRY_RUN" -eq 1 && -n "$CONTRACT_SRC" ]]; then
    need_provision=1
  elif [[ ! -f "$dest_contract" ]]; then
    need_provision=1
  fi

  local parsed_repo=""
  local parsed_host_dir=""
  local active_contract_for_parse=""

  if [[ "$need_provision" -eq 1 ]]; then
    if [[ -z "$CONTRACT_SRC" ]]; then
      die "--contract <path> is required for initial provisioning or with --sync-contract"
    fi
    if [[ ! -f "$CONTRACT_SRC" ]]; then
      die "source contract not found: '${CONTRACT_SRC}'"
    fi

    local parsed_lines=()
    mapfile -t parsed_lines < <(parse_contract_fields "$CONTRACT_SRC")
    parsed_repo="${parsed_lines[0]:-}"
    parsed_host_dir="${parsed_lines[1]:-}"
    active_contract_for_parse="$CONTRACT_SRC"

    run_cmd install -d -o "$TRAMMEL_USER" -g "$TRAMMEL_USER" -m 0700 "$project_etc"
    run_cmd install -o "$TRAMMEL_USER" -g "$TRAMMEL_USER" -m 0600 "$CONTRACT_SRC" "$dest_contract"

    if [[ -n "$parsed_host_dir" ]]; then
      if [[ ! -d "$parsed_host_dir" ]]; then
        die "held_out.host_dir '${parsed_host_dir}' referenced in '${CONTRACT_SRC}' does not exist"
      fi
      run_cmd rm -rf "$dest_heldout"
      run_cmd install -d -o "$TRAMMEL_USER" -g "$TRAMMEL_USER" -m 0700 "$dest_heldout"
      run_cmd cp -a "${parsed_host_dir}/." "${dest_heldout}/"
      rewrite_contract_host_dir "$dest_contract" "$dest_heldout"
    else
      log "No gates.held_out.host_dir declared in source contract"
    fi

    run_cmd chown -R "${TRAMMEL_USER}:${TRAMMEL_USER}" "$project_etc"
    run_cmd find "$project_etc" -type d -exec chmod 0700 {} +
    run_cmd find "$project_etc" -type f -exec chmod 0600 {} +
  else
    log "Existing contract '${dest_contract}' preserved (use --sync-contract to refresh)"
    active_contract_for_parse="$dest_contract"
    local parsed_lines=()
    mapfile -t parsed_lines < <(parse_contract_fields "$dest_contract")
    parsed_repo="${parsed_lines[0]:-}"
    parsed_host_dir="${parsed_lines[1]:-}"
  fi

  local repo_path=""
  if [[ -n "$REPO_OPT" ]]; then
    repo_path="$REPO_OPT"
  else
    repo_path="$parsed_repo"
  fi
  if [[ -z "$repo_path" ]]; then
    die "could not determine target repository path; set 'repo' in contract or pass --repo <dir>"
  fi
  if [[ ! -d "$repo_path" ]]; then
    die "target repository directory does not exist: '${repo_path}'"
  fi
  repo_path="$(cd "$repo_path" && pwd -P)"
  if ! git -C "$repo_path" rev-parse --git-dir >/dev/null 2>&1; then
    die "target path is not a valid Git repository: '${repo_path}'"
  fi
  if [[ -n "$REPO_OPT" && -n "$parsed_repo" && "$repo_path" != "$parsed_repo" ]]; then
    warn "--repo '${repo_path}' differs from repo='${parsed_repo}' in '${active_contract_for_parse}'; trammel authority serve reads 'repo' from ${dest_contract}"
  fi

  # 5. Git safe.directory, identity, and minimal POSIX ACLs for trammel
  log "Step 5/7: Configuring Git identity/safe.directory and minimal POSIX ACLs on ${repo_path}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_as_trammel git config --global --add safe.directory "$repo_path"
    run_as_trammel git config --global user.name "trammel-authority"
    run_as_trammel git config --global user.email "trammel@localhost"
  else
    if ! run_as_trammel git config --global --get-all safe.directory 2>/dev/null | grep -Fxq "$repo_path"; then
      run_as_trammel git config --global --add safe.directory "$repo_path"
    fi
    if [[ -z "$(run_as_trammel git config --global --get user.name 2>/dev/null || true)" ]]; then
      run_as_trammel git config --global user.name "trammel-authority"
    fi
    if [[ -z "$(run_as_trammel git config --global --get user.email 2>/dev/null || true)" ]]; then
      run_as_trammel git config --global user.email "trammel@localhost"
    fi
  fi

  apply_parent_traversal_acls "$repo_path"
  if [[ "$ALLOW_PROMOTE" -eq 1 ]]; then
    run_cmd setfacl -R -m "u:${TRAMMEL_USER}:rwX" "$repo_path"
    run_cmd setfacl -R -d -m "u:${TRAMMEL_USER}:rwX" "$repo_path"
  else
    run_cmd setfacl -R -m "u:${TRAMMEL_USER}:rX" "$repo_path"
  fi
  run_cmd setfacl -R -m "u:${TRAMMEL_USER}:rwX" "${repo_path}/.git"
  run_cmd setfacl -R -d -m "u:${TRAMMEL_USER}:rwX" "${repo_path}/.git"

  # 6. systemd environment file, template unit, and per-project drop-in
  log "Step 6/7: Writing systemd service.env, template unit, and per-project override.conf"
  local extra_args=""
  if [[ "$ALLOW_PROMOTE" -eq 1 ]]; then
    extra_args="--allow-promote"
  fi

  local service_path="$DEFAULT_BASE_PATH"
  local env_content
  env_content="$(printf 'ALLOWED_UIDS=%s\nSANDBOX_MODE=%s\nEXTRA_ARGS=%s' "$agent_uid" "$SANDBOX_MODE" "$extra_args")"
  if [[ -n "$EXTRA_PATH" ]]; then
    service_path="${EXTRA_PATH}:${DEFAULT_BASE_PATH}"
    env_content+="$(printf '\nPATH=%s' "$service_path")"
  fi
  write_file_strict "$service_env" "${TRAMMEL_USER}:${TRAMMEL_USER}" "0600" "$env_content"

  run_cmd install -o root -g root -m 0644 "$UNIT_SRC" "${SYSTEMD_DIR}/trammel-authority@.service"
  run_cmd install -d -o root -g root -m 0755 "$dropin_dir"

  local override_content
  override_content="$(printf '[Service]\nReadWritePaths=%s' "$repo_path")"
  write_file_strict "$dropin_file" "root:root" "0644" "$override_content"

  # 7. Canary bootstrap, service activation, and post-start isolation self-checks
  log "Step 7/7: Canary bootstrap, systemd start, and isolation self-verification"
  if [[ "$SKIP_CANARY" -eq 0 ]]; then
    if ! run_as_trammel env "PATH=${service_path}" "$BIN_DEST" canary \
      --contract "$dest_contract" \
      --db "$DB_PATH" \
      --jobs 4; then
      die "trammel canary failed for '${PROJECT}'; aborting before starting ${unit_name} (check canary.hunk_drift or missing toolchains in --extra-path)"
    fi
  else
    log "Skipping trammel canary (--skip-canary)"
  fi

  run_cmd systemctl daemon-reload
  run_cmd systemctl enable --now "$unit_name"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] wait up to 5s (0.2s interval) for Unix socket %s\n' "$sock_path"
  else
    local i
    local ready=0
    for i in $(seq 1 25); do
      if [[ -S "$sock_path" ]]; then
        ready=1
        break
      fi
      sleep 0.2
    done
    if [[ "$ready" -ne 1 ]]; then
      warn "socket '${sock_path}' did not appear within 5s; dumping recent journalctl logs:"
      journalctl -u "$unit_name" -n 40 --no-pager >&2 || true
      die "service '${unit_name}' failed to create '${sock_path}'"
    fi
  fi

  # 7a. Operator doctor check
  run_as_trammel "$BIN_DEST" doctor --contract "$dest_contract" --db "$DB_PATH"

  # 7b. Negative isolation proof: AGENT_USER must be denied access to held-out / project etc
  local neg_path="$dest_heldout"
  if [[ -z "$parsed_host_dir" ]]; then
    neg_path="$project_etc"
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_as_agent ls "$neg_path"
    printf '[dry-run] ^ verify permission denied (must fail)\n'
  else
    if run_as_agent ls "$neg_path" >/dev/null 2>&1; then
      die "ISOLATION FAILURE: agent user '${AGENT_USER}' was able to list '${neg_path}'"
    fi
    log "Negative isolation check PASS: '${AGENT_USER}' denied access to '${neg_path}'"
  fi

  # 7c. Positive isolation proof: AGENT_USER via trammel-client group gets authority_socket=PASS
  if [[ "$DRY_RUN" -eq 1 ]]; then
    run_as_agent_client "$BIN_DEST" doctor --authority-socket "$sock_path" --format json
    printf '[dry-run] ^ assert authority_socket == PASS\n'
  else
    local doc_json
    doc_json="$(run_as_agent_client "$BIN_DEST" doctor --authority-socket "$sock_path" --format json)"
    python3 - "$doc_json" <<'PY'
import json
import sys

doc = json.loads(sys.argv[1])
checks = {c.get("id"): c for c in doc.get("checks", [])}
auth = checks.get("authority_socket")
if not auth or auth.get("status") != "PASS":
    sys.stderr.write(f"expected authority_socket check PASS, got: {auth}\n")
    sys.exit(1)
print(f"[init-service] Positive isolation check PASS: {auth.get('summary')}")
PY
  fi

  cat <<EOF

=== Trammel Authority Service Ready (${PROJECT}) ===
Service : ${unit_name}
Socket  : ${sock_path}
PubKey  : ${PUB_KEY_SHARE}
Client commands (run as ${AGENT_USER}):
  trammel doctor   --authority-socket ${sock_path}
  trammel inspect  --authority-socket ${sock_path}
  trammel verify   --authority-socket ${sock_path} --diff candidate.patch --task-id <id>
  trammel dead-ends list --authority-socket ${sock_path}
  trammel escalate --authority-socket ${sock_path} --reason insufficient_spec --evidence-file note.txt
  trammel receipt verify --receipt promo.intoto.json --pub-key ${PUB_KEY_SHARE} --repo ${repo_path}

Note: If your current shell has not yet picked up group '${CLIENT_GROUP}', run:
  newgrp ${CLIENT_GROUP}
EOF
}

main "$@"
