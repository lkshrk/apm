#!/bin/sh
# Usage: tests/codex-local-prefs.sh <wheel path or uvx --from spec>. Runs APM from it (downloads its dependencies).
# Fails unless a Codex connection APM owns keeps hand-set settings and still receives manifest changes.
set -eu

spec=${1:?usage: codex-local-prefs.sh <uvx --from spec>}
uvx=$(command -v uvx) || { echo "uvx is required" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
home=$work/home
mkdir -p "$home/.apm" "$home/.codex" "$home/.claude"
printf '{}\n' > "$home/.claude.json"
: > "$home/.codex/config.toml"
config=$home/.codex/config.toml

manifest() {
  cat > "$home/.apm/apm.yml" <<EOF
name: local-prefs-test
version: 1.0.0
dependencies:
  mcp:
  - name: http-conn
    registry: false
    transport: http
    url: $1
  - name: stdio-conn
    registry: false
    transport: stdio
    command: /bin/true
    args: [$2]
    env:
      DECLARED: "1"
targets:
- claude
- codex
EOF
}

install() {
  env -i PATH=/usr/bin:/bin HOME="$home" XDG_CACHE_HOME="$work/cache" UV_CACHE_DIR="$HOME/.cache/uv" \
    "$uvx" --python 3.12 --from "$spec" apm install -g </dev/null >"$work/install-$1.log" 2>&1 || {
    cat "$work/install-$1.log" >&2
    printf '%s\n' "FAIL: install $1 exited non-zero" >&2
    exit 1
  }
}

manifest https://one.invalid/mcp/ '"a"'
install 1

# Hand edits Codex users make: a timeout, an extra env key and a per-tool approval.
sed -i.bak 's/^\[mcp_servers\.stdio-conn\]$/&\ntool_timeout_sec = 99/; s/^\[mcp_servers\.stdio-conn\.env\]$/&\nHAND_KEY = "kept"/' "$config"
rm -f "$config.bak"
printf '\n[mcp_servers.stdio-conn.tools.foo]\napproval_mode = "approve"\n' >> "$config"

manifest https://two.invalid/mcp/ '"a", "--new"'
install 2

fail=0
check() { grep -q -- "$2" "$config" || { printf '%s\n' "FAIL: $1" >&2; fail=1; }; }
check "hand-set tool_timeout_sec was dropped" 'tool_timeout_sec = 99'
check "hand-set env key was dropped" 'HAND_KEY = "kept"'
check "hand-set approval_mode was dropped" 'approval_mode = "approve"'
check "new args did not reach the edited connection" '"--new"'
check "new url did not reach Codex" 'two.invalid'
grep -q 'two.invalid' "$home/.claude.json" || { printf '%s\n' "FAIL: new url did not reach Claude" >&2; fail=1; }
[ "$fail" = 0 ] || { cat "$config" >&2; exit 1; }
printf '%s\n' "PASS: $spec keeps local Codex preferences and applies manifest changes"
