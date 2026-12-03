#!/usr/bin/env bash
# Cut a release: check prerequisites, bump the version, date the changelog
# entry, commit, tag, build the zipapp and the wheel. Never pushes; the
# maintainer reviews and pushes (and attaches dist/harvester-reports.pyz and
# the wheel to the GitHub release) afterwards.
#
# Usage: scripts/release.sh [--dry-run] X.Y.Z
set -euo pipefail

usage() {
    echo "Usage: $0 [--dry-run] X.Y.Z" >&2
    exit 1
}

dry_run=0
version=""
for arg in "$@"; do
    case "$arg" in
        --dry-run)
            dry_run=1
            ;;
        -*)
            usage
            ;;
        *)
            if [ -n "$version" ]; then
                echo "error: unexpected extra argument '$arg' (already got version '$version')" >&2
                usage
            fi
            version="$arg"
            ;;
    esac
done
[ -n "$version" ] || usage

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

# 1. the argument must be a semantic version.
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: '$version' is not a semantic version (X.Y.Z)" >&2
    exit 1
fi

current=$(python3 -c "import harvester_reports; print(harvester_reports.__version__)")
unreleased_heading="## [$version] - unreleased"

version_gt() {
    python3 - "$1" "$2" <<'PY'
import sys
a = tuple(int(x) for x in sys.argv[1].split("."))
b = tuple(int(x) for x in sys.argv[2].split("."))
sys.exit(0 if a > b else 1)
PY
}

# 2. the version must be greater than the current one, except for the first
# release of a version still pending (its changelog entry says "unreleased").
if [ "$version" = "$current" ]; then
    if ! grep -qF "$unreleased_heading" CHANGELOG.md; then
        echo "error: $version is already the current version and is not pending in CHANGELOG.md" >&2
        exit 1
    fi
elif ! version_gt "$version" "$current"; then
    echo "error: $version is not greater than the current version $current" >&2
    exit 1
fi

tag="v$version"

# 3. the tag for this version must not exist yet.
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    echo "error: tag $tag already exists" >&2
    exit 1
fi

# 4. the working tree must be clean.
if [ -n "$(git status --porcelain)" ]; then
    echo "error: working tree is not clean" >&2
    exit 1
fi

# 5. the tests must pass. HR_RELEASE_RUNNING tells tests/test_release.py to
# skip itself, so it does not try to run pytest again from inside pytest.
echo "running tests..."
HR_RELEASE_RUNNING=1 python3 -m pytest -q

# 6. CHANGELOG.md must have a section for this version.
if ! grep -qF "## [$version]" CHANGELOG.md; then
    echo "error: CHANGELOG.md has no entry for $version" >&2
    exit 1
fi

release_date=$(date +%F)
wheel_cmd="python3 -m pip wheel . --no-deps --no-build-isolation -w dist/"

if [ "$dry_run" = "1" ]; then
    echo "dry run: would set __version__ = \"$version\" in harvester_reports/__init__.py"
    echo "dry run: would replace '$unreleased_heading' with '## [$version] - $release_date' in CHANGELOG.md"
    echo "dry run: would run: git commit -am \"Release $version\""
    echo "dry run: would run: git tag -a $tag -m \"harvester-reports $version\""
    echo "dry run: would run: bash scripts/build-pyz.sh"
    echo "dry run: would run: bash scripts/build-bundle.sh $version"
    echo "dry run: would run: $wheel_cmd"
    exit 0
fi

sed -i "s/^__version__ = .*/__version__ = \"$version\"/" harvester_reports/__init__.py
if grep -qF "$unreleased_heading" CHANGELOG.md; then
    sed -i "s/^## \[$version\] - unreleased\$/## [$version] - $release_date/" CHANGELOG.md
fi

git commit -am "Release $version"
git tag -a "$tag" -m "harvester-reports $version"
bash scripts/build-pyz.sh
bash scripts/build-bundle.sh "$version"

wheel=""
if python3 -m pip --version >/dev/null 2>&1 && python3 -c "import setuptools" >/dev/null 2>&1; then
    # a stale build/ or egg-info from a previous build could ship a module that was since
    # removed from harvester_reports/, so start and end this step with a clean slate.
    rm -rf build harvester_reports.egg-info
    $wheel_cmd
    rm -rf build harvester_reports.egg-info
    wheel="$root/dist/harvester_reports-$version-py3-none-any.whl"
else
    echo "warning: pip or setuptools missing, wheel not built; install them and run: $wheel_cmd" >&2
fi

echo "released $version, tagged $tag (not pushed; push the branch and the tag after review)"
echo "artifact: $root/dist/harvester-reports-$version.zip (single download: tool, docs, examples, collector)"
echo "artifact: $root/dist/harvester-reports.pyz"
if [ -n "$wheel" ]; then
    echo "artifact: $wheel"
fi
