#!/usr/bin/env bash
# Automated static and --dry-run test suite for deploy/systemd scripts (no sudo required).
set -euo pipefail
umask 0077

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly INIT_SCRIPT="${SCRIPT_DIR}/init-service.sh"
readonly EXIT_SCRIPT="${SCRIPT_DIR}/exit-service.sh"
readonly UNIT_FILE="${SCRIPT_DIR}/trammel-authority@.service"

PASS_COUNT=0
FAIL_COUNT=0

TMP_DIR="$(mktemp -d /tmp/trammel-systemd-test.XXXXXX)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '[PASS] %s\n' "$*"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '[FAIL] %s\n' "$*" >&2
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local desc="$3"
  if grep -Fq -- "$needle" <<< "$haystack"; then
    pass "$desc"
  else
    fail "$desc (missing: ${needle})"
  fi
}

assert_fails() {
  local desc="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    fail "$desc (unexpected exit 0)"
  else
    pass "$desc"
  fi
}

printf '=== 1. Bash syntax check (bash -n) ===\n'
if bash -n "$INIT_SCRIPT" "$EXIT_SCRIPT" "${SCRIPT_DIR}/test_scripts.sh"; then
  pass "bash -n passed for init-service.sh, exit-service.sh, test_scripts.sh"
else
  fail "bash -n failed"
fi

printf '\n=== 2. Optional shellcheck ===\n'
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -S warning "$INIT_SCRIPT" "$EXIT_SCRIPT"; then
    pass "shellcheck passed on init-service.sh and exit-service.sh"
  else
    fail "shellcheck reported warnings/errors"
  fi
else
  printf '[SKIP] shellcheck not installed\n'
fi

printf '\n=== 3. Static security invariants (no eval, strict mode, isolated sudo, no sg) ===\n'
for s in "$INIT_SCRIPT" "$EXIT_SCRIPT"; do
  name="$(basename "$s")"
  if grep -Eq '(^|[[:space:];|&])eval[[:space:]]' "$s"; then
    fail "${name} contains forbidden 'eval'"
  else
    pass "${name} contains zero 'eval'"
  fi
  if grep -Fq 'set -euo pipefail' "$s" && grep -Fq 'umask 0077' "$s"; then
    pass "${name} enforces set -euo pipefail and umask 0077"
  else
    fail "${name} missing strict mode or umask 0077"
  fi
  if grep -Eq '(^|[[:space:];|&"'\''])sg[[:space:]]' "$s"; then
    fail "${name} invokes forbidden 'sg ' command"
  else
    pass "${name} has zero 'sg ' invocations"
  fi
done

if grep -Eq 'sudo[[:space:]].*-u' "$EXIT_SCRIPT"; then
  fail "exit-service.sh contains unisolated sudo -u invocation"
else
  pass "exit-service.sh contains zero sudo -u invocations"
fi

INIT_TEXT="$(cat "$INIT_SCRIPT")"
assert_contains "$INIT_TEXT" 'run_as_trammel()' "init-service.sh defines run_as_trammel helper"
assert_contains "$INIT_TEXT" '(cd /var/lib/trammel && sudo -H -u trammel "$@")' "run_as_trammel isolates cwd to /var/lib/trammel with sudo -H -u trammel"
assert_contains "$INIT_TEXT" 'run_as_agent()' "init-service.sh defines run_as_agent helper"
assert_contains "$INIT_TEXT" '(cd /tmp && sudo -H -u "$AGENT_USER" "$@")' "run_as_agent isolates cwd to /tmp with sudo -H -u"
assert_contains "$INIT_TEXT" 'run_as_agent_client()' "init-service.sh defines run_as_agent_client helper"
assert_contains "$INIT_TEXT" '(cd /tmp && sudo -H -u "$AGENT_USER" -g trammel-client "$@")' "run_as_agent_client isolates cwd to /tmp with sudo -H -u -g trammel-client"

UNISOLATED_SUDO="$(grep -n 'sudo -H -u' "$INIT_SCRIPT" | grep -v '(cd /var/lib/trammel && sudo -H -u trammel' | grep -v '(cd /tmp && sudo -H -u ' || true)"
if [[ -z "$UNISOLATED_SUDO" ]]; then
  pass "init-service.sh has zero unisolated sudo -H -u calls outside helpers"
else
  fail "init-service.sh has unisolated sudo -H -u calls: ${UNISOLATED_SUDO}"
fi

printf '\n=== 4. Fail-closed validation of invalid project names & flags ===\n'
for bad in "../evil" "a/b" "foo bar" "" "a..b" "-leadingdash"; do
  assert_fails "init-service.sh rejects invalid --project '${bad}'" \
    "$INIT_SCRIPT" --project "$bad" --dry-run
  assert_fails "exit-service.sh rejects invalid --project '${bad}'" \
    "$EXIT_SCRIPT" --project "$bad" --dry-run
done

assert_fails "exit-service.sh rejects --purge-project without --yes" \
  "$EXIT_SCRIPT" --project valid-proj --purge-project --dry-run
assert_fails "exit-service.sh rejects --revoke-acl without --yes" \
  "$EXIT_SCRIPT" --project valid-proj --revoke-acl --dry-run
assert_fails "exit-service.sh rejects --purge-project with --all" \
  "$EXIT_SCRIPT" --all --purge-project --yes --dry-run
assert_fails "exit-service.sh rejects --project combined with --all" \
  "$EXIT_SCRIPT" --project valid-proj --all --dry-run
assert_fails "init-service.sh rejects --sandbox invalid" \
  "$INIT_SCRIPT" --project valid-proj --sandbox invalid --dry-run
assert_fails "init-service.sh rejects --agent-user root" \
  "$INIT_SCRIPT" --project valid-proj --agent-user root --dry-run
assert_fails "init-service.sh rejects --agent-user trammel" \
  "$INIT_SCRIPT" --project valid-proj --agent-user trammel --dry-run

printf '\n=== 5. Full --dry-run of init-service.sh with disposable fixture ===\n'
FAKE_REPO="${TMP_DIR}/sample-repo"
FAKE_HELDOUT="${TMP_DIR}/sample-held-out"
FAKE_CONTRACT="${TMP_DIR}/trammel.toml"
FAKE_BIN="${TMP_DIR}/fake-trammel"

mkdir -p "$FAKE_REPO" "$FAKE_HELDOUT"
git -C "$FAKE_REPO" init -q
printf 'hello\n' > "${FAKE_REPO}/README.txt"
printf 'secret test\n' > "${FAKE_HELDOUT}/boundary.txt"
printf '#!/usr/bin/env bash\necho trammel v1.0.0\n' > "$FAKE_BIN"
chmod 0755 "$FAKE_BIN"

cat > "$FAKE_CONTRACT" <<EOF
schema_version = 1
name = "sample-proj"
repo = "${FAKE_REPO}"
base_ref = "HEAD"

[gates.held_out]
host_dir = "${FAKE_HELDOUT}"
mount_to = ".held-out"
disclosure = "summary"
EOF

INIT_OUT="$("$INIT_SCRIPT" \
  --project "sample-proj" \
  --contract "$FAKE_CONTRACT" \
  --bin "$FAKE_BIN" \
  --upgrade-bin \
  --sandbox local \
  --allow-promote \
  --extra-path "/opt/rust/bin" \
  --dry-run 2>&1)"

assert_contains "$INIT_OUT" "Step 2/7:" "init dry-run reaches Step 2 (user/group/binary)"
assert_contains "$INIT_OUT" "install -o root -g root -m 0755" "init dry-run plans binary install"
assert_contains "$INIT_OUT" "(cd /var/lib/trammel && sudo -H -u trammel /usr/local/bin/trammel keygen --out-private /var/lib/trammel/authority.pem --out-public /var/lib/trammel/authority.pub.pem)" "init dry-run plans isolated Ed25519 keygen"
assert_contains "$INIT_OUT" "install -o root -g root -m 0644 /var/lib/trammel/authority.pub.pem /usr/local/share/trammel/authority.pub.pem" "init dry-run plans public key export"
assert_contains "$INIT_OUT" "rewrite [gates.held_out].host_dir = /etc/trammel/sample-proj/held-out in /etc/trammel/sample-proj/trammel.toml" "init dry-run plans host_dir rewrite"
assert_contains "$INIT_OUT" "(cd /var/lib/trammel && sudo -H -u trammel git config --global --add safe.directory" "init dry-run plans isolated git safe.directory"
assert_contains "$INIT_OUT" "setfacl -R -m u:trammel:rwX" "init dry-run plans repo ACL with --allow-promote"
assert_contains "$INIT_OUT" "setfacl -R -d -m u:trammel:rwX" "init dry-run plans default ACL on .git"
assert_contains "$INIT_OUT" "write /etc/trammel/sample-proj/service.env (owner=trammel:trammel mode=0600)" "init dry-run plans service.env"
assert_contains "$INIT_OUT" "EXTRA_ARGS=--allow-promote" "init dry-run includes EXTRA_ARGS=--allow-promote"
assert_contains "$INIT_OUT" "PATH=/opt/rust/bin:" "init dry-run includes --extra-path in service.env"
assert_contains "$INIT_OUT" "write /etc/systemd/system/trammel-authority@sample-proj.service.d/override.conf" "init dry-run plans override.conf drop-in"
assert_contains "$INIT_OUT" "ReadWritePaths=${FAKE_REPO}" "init dry-run injects ReadWritePaths=<repo>"
assert_contains "$INIT_OUT" "(cd /var/lib/trammel && sudo -H -u trammel env PATH=/opt/rust/bin:" "init dry-run plans isolated canary bootstrap"
assert_contains "$INIT_OUT" "canary --contract /etc/trammel/sample-proj/trammel.toml --db /var/lib/trammel/trammel.db --jobs 4)" "init dry-run passes canary args"
assert_contains "$INIT_OUT" "systemctl enable --now trammel-authority@sample-proj.service" "init dry-run plans systemctl enable --now"
assert_contains "$INIT_OUT" "(cd /var/lib/trammel && sudo -H -u trammel /usr/local/bin/trammel doctor --contract /etc/trammel/sample-proj/trammel.toml --db /var/lib/trammel/trammel.db)" "init dry-run plans isolated operator doctor"
assert_contains "$INIT_OUT" "ls /etc/trammel/sample-proj/held-out)" "init dry-run plans isolated negative isolation proof"
assert_contains "$INIT_OUT" "(cd /tmp && sudo -H -u " "init dry-run isolates agent cwd to /tmp"
assert_contains "$INIT_OUT" "-g trammel-client /usr/local/bin/trammel doctor --authority-socket /run/trammel/sample-proj.sock --format json)" "init dry-run plans isolated positive isolation proof with -g trammel-client"
assert_contains "$INIT_OUT" "assert authority_socket == PASS" "init dry-run checks authority_socket == PASS"

if grep -Eq '(^|[[:space:];|&])sg[[:space:]]' <<< "$INIT_OUT"; then
  fail "init dry-run output unexpectedly references 'sg '"
else
  pass "init dry-run output contains zero references to 'sg '"
fi

if [[ ! -e "/etc/trammel/sample-proj" && ! -e "/etc/systemd/system/trammel-authority@sample-proj.service.d" ]]; then
  pass "init dry-run left system paths untouched"
else
  fail "init dry-run unexpectedly touched system paths"
fi

printf '\n=== 6. Full --dry-run of exit-service.sh ===\n'
EXIT_OUT="$("$EXIT_SCRIPT" \
  --project "sample-proj" \
  --repo "$FAKE_REPO" \
  --disable \
  --revoke-acl \
  --purge-project \
  --yes \
  --dry-run 2>&1)"

assert_contains "$EXIT_OUT" "systemctl stop trammel-authority@sample-proj.service" "exit dry-run plans systemctl stop"
assert_contains "$EXIT_OUT" "systemctl disable trammel-authority@sample-proj.service" "exit dry-run plans systemctl disable"
assert_contains "$EXIT_OUT" "check for orphan Unix socket at /run/trammel/sample-proj.sock" "exit dry-run plans orphan socket check"
assert_contains "$EXIT_OUT" "worktree list" "exit dry-run plans residual git worktree check"
assert_contains "$EXIT_OUT" "setfacl -R -x u:trammel" "exit dry-run plans repo ACL revocation"
assert_contains "$EXIT_OUT" "setfacl -R -d -x u:trammel" "exit dry-run plans .git default ACL revocation"
assert_contains "$EXIT_OUT" "rm -rf /etc/systemd/system/trammel-authority@sample-proj.service.d" "exit dry-run plans drop-in purge"
assert_contains "$EXIT_OUT" "rm -rf /etc/trammel/sample-proj" "exit dry-run plans /etc/trammel/<project> purge"
assert_contains "$EXIT_OUT" "systemctl daemon-reload" "exit dry-run plans daemon-reload"
assert_contains "$EXIT_OUT" "Preserved untouched: /var/lib/trammel/trammel.db, /var/lib/trammel/authority.pem" "exit dry-run confirms DB and keys preservation"

printf '\n=== 7. Structural validation of trammel-authority@.service ===\n'
UNIT_TEXT="$(cat "$UNIT_FILE")"
for directive in \
  "User=trammel" \
  "Group=trammel-client" \
  "UMask=0077" \
  "RuntimeDirectory=trammel" \
  "RuntimeDirectoryMode=0750" \
  "RuntimeDirectoryPreserve=yes" \
  "EnvironmentFile=/etc/trammel/%i/service.env" \
  "--socket /run/trammel/%i.sock" \
  "--socket-mode 0660" \
  "--contract /etc/trammel/%i/trammel.toml" \
  "--db /var/lib/trammel/trammel.db" \
  "--audit-log /var/log/trammel/%i-audit.jsonl" \
  "--escalations-out /var/log/trammel/%i-escalations.jsonl" \
  "--sign-key /var/lib/trammel/authority.pem" \
  '--allowed-uid "${ALLOWED_UIDS}"' \
  '--sandbox "${SANDBOX_MODE}"' \
  "Restart=on-failure" \
  "RestartSec=2s" \
  "TimeoutStopSec=15s" \
  "NoNewPrivileges=yes" \
  "PrivateTmp=yes" \
  "ProtectSystem=strict" \
  "ProtectControlGroups=yes" \
  "ProtectKernelTunables=yes" \
  "ProtectKernelModules=yes" \
  "LockPersonality=yes" \
  "RestrictSUIDSGID=yes" \
  "ReadWritePaths=/var/lib/trammel /var/log/trammel /run/trammel"; do
  assert_contains "$UNIT_TEXT" "$directive" "unit contains directive: ${directive}"
done

if command -v systemd-analyze >/dev/null 2>&1; then
  VERIFY_DIR="${TMP_DIR}/systemd-verify"
  mkdir -p "$VERIFY_DIR"
  cp "$UNIT_FILE" "${VERIFY_DIR}/trammel-authority@sample.service"
  # Run systemd-analyze verify without root; ignore only expected missing-binary/user notices
  SA_OUT="$(systemd-analyze verify "${VERIFY_DIR}/trammel-authority@sample.service" 2>&1 || true)"
  if grep -Eqi 'Unknown (section|key|lvalue)|Failed to parse|Syntax error|Trailing garbage|Invalid' <<< "$SA_OUT"; then
    fail "systemd-analyze verify reported parse/syntax errors: ${SA_OUT}"
  else
    pass "systemd-analyze verify reported zero syntax/directive errors"
  fi
else
  printf '[SKIP] systemd-analyze not installed\n'
fi

printf '\n=== Summary: %d passed, %d failed ===\n' "$PASS_COUNT" "$FAIL_COUNT"
if [[ "$FAIL_COUNT" -ne 0 ]]; then
  exit 1
fi
