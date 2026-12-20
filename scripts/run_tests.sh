#!/usr/bin/env bash
# Run a test command where the real CyberSentinelAI databases cannot be reached (ADR-016).
#
#   scripts/run_tests.sh --chdir backend .venv/bin/python -m pytest -q
#   scripts/run_tests.sh --chdir src-tauri cargo test --offline
#
# A bubblewrap mount namespace covers every real data directory with an empty,
# mode-000 tmpfs. Child processes inherit the namespace whatever environment,
# working directory or database URL they are given. Nothing on the host changes.
#
# CYBERSENTINEL_TEST_NO_DOCKER=1    also hide both Docker sockets
#
# A temporary "canary" database is hidden the same way, so the tests can prove that
# the hiding works without touching a real one. The sandbox cannot be nested.
set -euo pipefail

usage() { echo "usage: $0 [--chdir DIR] COMMAND [ARG...]" >&2; exit 64; }

repo="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd -P)"
workdir="$PWD"
if [[ "${1:-}" == "--chdir" ]]; then
    [[ $# -ge 2 ]] || usage
    workdir="$(cd "$2" && pwd -P)"
    shift 2
fi
[[ $# -ge 1 ]] || usage
command -v bwrap >/dev/null || { echo "bubblewrap (bwrap) is required; refusing to run unsandboxed." >&2; exit 69; }

# The account's real home, whatever HOME says.
home="$(getent passwd "$(id -u)" | cut -d: -f6)"
[[ -n "$home" ]] || { echo "Cannot determine the home directory." >&2; exit 69; }

# Keep in step with backend/tests/sandbox_guard.py.
protected=(
    "$repo/backend/data"
    "$repo/data"
    "$home/.local/share/ai.cybersentinel.desktop"
    "${XDG_DATA_HOME:-$home/.local/share}/ai.cybersentinel.desktop"
    "/var/lib/cybersentinel"
)
canary="$(mktemp -d "${TMPDIR:-/tmp}/cybersentinel-canary.XXXXXX")"
trap 'rm -f "$canary/cybersentinel.db"; rmdir "$canary"' EXIT
printf 'canary\n' >"$canary/cybersentinel.db"
protected+=("$canary")

args=(--die-with-parent --dev-bind / / --unshare-pid --proc /proc)
masked=()
declare -A seen=()
for directory in "${protected[@]}"; do
    # Only existing directories: mounting over a missing one would create it on the host.
    [[ -n "$directory" && -d "$directory" ]] || continue
    real="$(readlink -f "$directory")"
    [[ -z "${seen[$real]:-}" ]] || continue
    seen[$real]=1
    masked+=("$real")
    args+=(--perms 000 --tmpfs "$real")
done

if [[ "${CYBERSENTINEL_TEST_NO_DOCKER:-}" == "1" ]]; then
    for socket in /run/docker.sock "/run/user/$(id -u)/docker.sock"; do
        [[ -S "$socket" ]] && args+=(--ro-bind /dev/null "$(readlink -f "$socket")")
    done
fi

# Second line of defence: notice if anything in a hidden directory changed anyway.
# A desktop application running at the same time also trips this.
fingerprint() {
    local directory
    for directory in "${masked[@]}"; do
        if [[ -r "$directory" ]]; then
            find "$directory" -maxdepth 1 -type f -name '*.db*' -print0 |
                sort -z | xargs -0 -r sha256sum
        fi
    done
}
before="$(fingerprint)"
status=0
bwrap "${args[@]}" --setenv CYBERSENTINEL_TEST_SANDBOX 1 \
    --setenv CYBERSENTINEL_TEST_CANARY "$canary/cybersentinel.db" --chdir "$workdir" -- "$@" || status=$?
if [[ "$(fingerprint)" != "$before" ]]; then
    echo "ERROR: a protected database changed while the tests were running." >&2
    exit 70
fi
exit "$status"
