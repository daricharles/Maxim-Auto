#!/usr/bin/env bash
# Stage the backend for /opt/cybersentinel. Copies files and records pinned versions.
# Installs nothing, downloads nothing and needs no privileges.
#
# Usage: scripts/build_backend_release.sh <new-staging-directory>
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?usage: build_backend_release.sh <new-staging-directory>}"
python="${PYTHON:-$repo/backend/.venv/bin/python}"

if [[ -e "$out" ]]; then
    echo "refusing to reuse existing path: $out" >&2
    exit 1
fi

# The backend finds execution/ three levels above app/services, so keep the layout.
mkdir -p "$out/backend" "$out/execution"
for item in app migrations alembic.ini pyproject.toml README.md; do
    cp -R "$repo/backend/$item" "$out/backend/"
done
cp -R "$repo/execution/." "$out/execution/"
find "$out" -type d -name __pycache__ -prune -exec rm -rf {} +

# Pin the runtime dependency closure to the versions in the development environment.
"$python" -I - "$out/backend/pyproject.toml" > "$out/requirements.lock" <<'PY'
import re
import sys
import tomllib
from importlib.metadata import PackageNotFoundError, distribution

from packaging.requirements import Requirement

with open(sys.argv[1], "rb") as handle:
    pending = [Requirement(d) for d in tomllib.load(handle)["project"]["dependencies"]]
pinned: dict[str, str] = {}
while pending:
    requirement = pending.pop()
    name = re.sub(r"[-_.]+", "-", requirement.name).lower()
    if name in pinned:
        continue
    try:
        found = distribution(name)
    except PackageNotFoundError:
        sys.exit(f"dependency not installed, cannot pin: {name}")
    pinned[name] = found.version
    for text in found.requires or []:
        child = Requirement(text)
        if child.marker is None or child.marker.evaluate({"extra": ""}):
            pending.append(child)
for name in sorted(pinned):
    print(f"{name}=={pinned[name]}")
PY

(cd "$out" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
echo "staged in $out ($(wc -l < "$out/requirements.lock") pinned packages)"
