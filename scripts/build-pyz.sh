#!/bin/sh
# Build a single-file dist/harvester-reports.pyz with the standard library
# zipapp module. The result needs only Python 3.9+ and kubectl at run time
# (PyYAML is only required for --bundle and --config, and is loaded lazily).
#
# Usage: scripts/build-pyz.sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp -r "$root/harvester_reports" "$stage/harvester_reports"
find "$stage" -name '__pycache__' -type d -exec rm -rf {} +

cat > "$stage/__main__.py" <<'EOF'
from harvester_reports.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
EOF

mkdir -p "$root/dist"
python3 -m zipapp "$stage" -o "$root/dist/harvester-reports.pyz" -p "/usr/bin/env python3"

echo "built $root/dist/harvester-reports.pyz"
