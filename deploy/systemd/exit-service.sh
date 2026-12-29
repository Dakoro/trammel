#!/usr/bin/env bash
# Cleanly stop (and optionally disable/clean up) trammel-authority@<project>.service.
# Never deletes /var/lib/trammel/trammel.db, Ed25519 keys, or /var/log/trammel/.
set -euo pipefail
umask 0077

readonly ETC_BASE="/etc/trammel"
readonly RUN_DIR="/run/trammel"
readonly SYSTEMD_DIR="/etc/systemd/system"
readonly TRAMMEL_USER="trammel"

PROJECT=""
ALL_MODE=0
DISABLE_SVC=0
PURGE_PROJECT=0
REVOKE_ACL=0
REPO_OPT=""
YES_CONFIRM=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage:
  sudo ./deploy/systemd/exit-service.sh (--project <name> | --all) [options]

Options:
  --project <name>          Arrête trammel-authority@<name>.service
  --all                     Arrête toutes les instances actives trammel-authority@*.service
  --disable                 Désactive aussi le démarrage automatique (systemctl disable)
  --purge-project           Supprime /etc/trammel/<name>/ et le drop-in systemd (exige --yes ;
                            ne supprime JAMAIS /var/lib/trammel/trammel.db ni les clés Ed25519)
  --revoke-acl              Retire les ACL POSIX de l'utilisateur trammel sur --repo (ou repo du contrat)
  --repo <dir>              Chemin explicite du dépôt pour --revoke-acl / contrôle worktrees
  --yes                     Confirmation requise pour --purge-project ou --revoke-acl
  --dry-run                 Affiche les actions prévues sans modifier le système
  -h, --help                Affiche l'aide
EOF
}

log() {
  printf '[exit-service] %s\n' "$*"
}

warn() {
  printf '[exit-service] WARN: %s\n' "$*" >&2
}

die() {
  printf '[exit-service] ERROR: %s\n' "$*" >&2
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

validate_project_name() {
  local name="$1"
  if [[ -z "$name" ]]; then
    die "project name cannot be empty"
  fi
  if [[ "$name" == *..* ]] || [[ ! "$name" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]]; then
    die "invalid project name '${name}': must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ and not contain '..'"
  fi
}

require_tool() {
  local tool="$1"
  if ! command -v "$tool" >/dev/null 2>&1; then
    die "required command '${tool}' not found in PATH"
  fi
}

extract_repo_from_contract() {
  local toml_path="$1"
  if [[ ! -r "$toml_path" ]]; then
    return 0
  fi
  python3 - "$toml_path" <<'PY' 2>/dev/null || true
import re
import sys

raw = open(sys.argv[1], "r", encoding="utf-8").read()
repo = ""
try:
    import tomllib
    data = tomllib.loads(raw)
    if isinstance(data.get("repo"), str):
        repo = data["repo"]
except ModuleNotFoundError:
    section = ""
    kv_re = re.compile(r'^\s*repo\s*=\s*"([^"]*)"\s*(?:#.*)?$')
    sec_re = re.compile(r'^\s*\[([^\]]+)\]\s*(?:#.*)?$')
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if sec_re.match(s):
            section = sec_re.match(s).group(1).strip()
            continue
        if section == "":
            m = kv_re.match(line)
            if m:
                repo = m.group(1)
                break
if repo and "\n" not in repo:
    print(repo)
PY
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --project)
        require_arg "$1" "$#"
        PROJECT="$2"
        shift 2
        ;;
      --all)
        ALL_MODE=1
        shift
        ;;
      --disable)
        DISABLE_SVC=1
        shift
        ;;
      --purge-project)
        PURGE_PROJECT=1
        shift
        ;;
      --revoke-acl)
        REVOKE_ACL=1
        shift
        ;;
      --repo)
        require_arg "$1" "$#"
        REPO_OPT="$2"
        shift 2
        ;;
      --yes)
        YES_CONFIRM=1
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

stop_single_project() {
  local proj="$1"
  validate_project_name "$proj"

  local unit_name="trammel-authority@${proj}.service"
  local project_etc="${ETC_BASE}/${proj}"
  local contract_path="${project_etc}/trammel.toml"
  local dropin_dir="${SYSTEMD_DIR}/${unit_name}.d"
  local sock_path="${RUN_DIR}/${proj}.sock"

  # Determine REPO_PATH before any purge
  local repo_path=""
  if [[ -n "$REPO_OPT" ]]; then
    repo_path="$REPO_OPT"
  elif [[ -r "$contract_path" ]]; then
    repo_path="$(extract_repo_from_contract "$contract_path")"
  fi

  log "Stopping ${unit_name} (repo=${repo_path:-<unknown>})"
  run_cmd systemctl stop "$unit_name"

  if [[ "$DISABLE_SVC" -eq 1 || "$PURGE_PROJECT" -eq 1 ]]; then
    run_cmd systemctl disable "$unit_name"
  fi

  # Post-stop checks
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] verify systemctl is-active %q != active\n' "$unit_name"
    printf '[dry-run] check for orphan Unix socket at %q (only unlink if -S and not -L)\n' "$sock_path"
  else
    local state
    state="$(systemctl is-active "$unit_name" 2>/dev/null || true)"
    if [[ "$state" == "active" || "$state" == "activating" || "$state" == "reloading" ]]; then
      die "service '${unit_name}' is still in state '${state}' after systemctl stop"
    fi
    log "Service '${unit_name}' state: ${state:-inactive}"

    if [[ -L "$sock_path" ]]; then
      warn "refusing to remove symlink at '${sock_path}'"
    elif [[ -S "$sock_path" ]]; then
      warn "orphan Unix socket detected at '${sock_path}'; removing cleanly"
      rm -f "$sock_path"
    elif [[ -e "$sock_path" ]]; then
      warn "non-socket path exists at '${sock_path}'; leaving untouched"
    else
      log "Socket '${sock_path}' cleanly absent"
    fi
  fi

  # Residual worktree check
  if [[ -n "$repo_path" && -d "$repo_path" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '[dry-run] git -C %q worktree list (alert if residual worktrees present)\n' "$repo_path"
    elif command -v git >/dev/null 2>&1 && git -C "$repo_path" rev-parse --git-dir >/dev/null 2>&1; then
      local wt_output wt_count
      wt_output="$(git -C "$repo_path" worktree list --porcelain 2>/dev/null || true)"
      wt_count="$(printf '%s\n' "$wt_output" | grep -c '^worktree ' || true)"
      if [[ "$wt_count" -gt 1 ]]; then
        warn "residual git worktree(s) detected in '${repo_path}' (count=${wt_count}):"
        git -C "$repo_path" worktree list >&2 || true
      else
        log "Git worktree list clean for '${repo_path}'"
      fi
    fi
  fi

  # Optional ACL revocation (never touches parent directory traversal ACLs)
  if [[ "$REVOKE_ACL" -eq 1 ]]; then
    if [[ -z "$repo_path" ]]; then
      warn "--revoke-acl requested for '${proj}' but repository path could not be determined; pass --repo <dir>"
    elif [[ "$DRY_RUN" -eq 0 && ! -d "$repo_path" ]]; then
      warn "--revoke-acl: repository '${repo_path}' does not exist; skipping"
    else
      run_cmd setfacl -R -x "u:${TRAMMEL_USER}" "$repo_path"
      run_cmd setfacl -R -d -x "u:${TRAMMEL_USER}" "${repo_path}/.git"
      log "Revoked '${TRAMMEL_USER}' ACLs on '${repo_path}' (parent directory traversal ACLs intentionally untouched)"
    fi
  fi

  # Optional per-project purge (never touches /var/lib/trammel or /var/log/trammel)
  if [[ "$PURGE_PROJECT" -eq 1 ]]; then
    run_cmd rm -rf "$dropin_dir"
    run_cmd rm -rf "$project_etc"
    run_cmd systemctl daemon-reload
    log "Purged project config '${project_etc}' and drop-in '${dropin_dir}'"
  fi
}

main() {
  parse_args "$@"

  # 1. Fail-closed validation
  if [[ -n "$PROJECT" && "$ALL_MODE" -eq 1 ]]; then
    die "--project and --all are mutually exclusive"
  fi
  if [[ -z "$PROJECT" && "$ALL_MODE" -eq 0 ]]; then
    die "either --project <name> or --all is required"
  fi
  if [[ -n "$PROJECT" ]]; then
    validate_project_name "$PROJECT"
  fi
  if [[ "$PURGE_PROJECT" -eq 1 && "$ALL_MODE" -eq 1 ]]; then
    die "--purge-project cannot be combined with --all (purge project by project only)"
  fi
  if [[ "$PURGE_PROJECT" -eq 1 && "$YES_CONFIRM" -ne 1 ]]; then
    die "--purge-project requires explicit --yes confirmation"
  fi
  if [[ "$REVOKE_ACL" -eq 1 && "$YES_CONFIRM" -ne 1 ]]; then
    die "--revoke-acl requires explicit --yes confirmation"
  fi
  if [[ -n "$REPO_OPT" && "$ALL_MODE" -eq 1 ]]; then
    die "--repo cannot be combined with --all"
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    if [[ "${EUID}" -ne 0 ]]; then
      die "this script must be run as root (use sudo), or pass --dry-run to preview"
    fi
    require_tool systemctl
    if [[ "$REVOKE_ACL" -eq 1 ]]; then
      require_tool setfacl
    fi
  fi

  local targets=()
  if [[ "$ALL_MODE" -eq 1 ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '[dry-run] systemctl list-units --type=service --state=active --no-legend --plain trammel-authority@*.service\n'
      if command -v systemctl >/dev/null 2>&1; then
        local unit inst
        while IFS= read -r unit; do
          [[ -z "$unit" ]] && continue
          inst="${unit#trammel-authority@}"
          inst="${inst%.service}"
          targets+=("$inst")
        done < <(systemctl list-units --type=service --state=active --no-legend --plain 'trammel-authority@*.service' 2>/dev/null | awk '{print $1}' || true)
      fi
      if [[ "${#targets[@]}" -eq 0 ]]; then
        log "[dry-run] No currently active trammel-authority@*.service instances found"
      fi
    else
      local unit inst
      while IFS= read -r unit; do
        [[ -z "$unit" ]] && continue
        inst="${unit#trammel-authority@}"
        inst="${inst%.service}"
        targets+=("$inst")
      done < <(systemctl list-units --type=service --state=active --no-legend --plain 'trammel-authority@*.service' | awk '{print $1}')
      if [[ "${#targets[@]}" -eq 0 ]]; then
        log "No active trammel-authority@*.service instances to stop"
      fi
    fi
  else
    targets=("$PROJECT")
  fi

  local proj
  for proj in "${targets[@]}"; do
    stop_single_project "$proj"
  done

  log "Preserved untouched: /var/lib/trammel/trammel.db, /var/lib/trammel/authority.pem, /var/lib/trammel/authority.pub.pem, /var/log/trammel/"
}

main "$@"
