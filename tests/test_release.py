import os
import shutil
import subprocess

import pytest

from harvester_reports import __version__

if os.environ.get("HR_RELEASE_RUNNING"):
    pytest.skip("release.sh is already running pytest, skip to avoid recursion", allow_module_level=True)

if shutil.which("git") is None:
    pytest.skip("git not available", allow_module_level=True)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if not os.path.isdir(os.path.join(REPO_ROOT, ".git")):
    pytest.skip("not a git checkout, release.sh needs a repository to clone", allow_module_level=True)


def _clone(tmp_path):
    clone_dir = tmp_path / "clone"
    subprocess.run(["git", "clone", "--quiet", REPO_ROOT, str(clone_dir)], check=True)
    return clone_dir


def _next_patch(version):
    major, minor, patch = (int(x) for x in version.split("."))
    return "%d.%d.%d" % (major, minor, patch + 1)


def test_dry_run_releases_current_version(tmp_path):
    clone_dir = _clone(tmp_path)
    result = subprocess.run(
        ["bash", "scripts/release.sh", "--dry-run", __version__],
        cwd=str(clone_dir),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("v" + __version__) in result.stdout + result.stderr


def test_dry_run_rejects_invalid_version(tmp_path):
    clone_dir = _clone(tmp_path)
    result = subprocess.run(
        ["bash", "scripts/release.sh", "--dry-run", "not-a-version"],
        cwd=str(clone_dir),
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0


def test_dry_run_rejects_a_second_positional_argument(tmp_path):
    # Both arguments are the current version, which a dry run would otherwise accept on its
    # own (an "- unreleased" entry already exists for it): this isolates the extra-argument
    # check from every other reason the script could fail for.
    clone_dir = _clone(tmp_path)
    result = subprocess.run(
        ["bash", "scripts/release.sh", "--dry-run", __version__, __version__],
        cwd=str(clone_dir),
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    output = (result.stdout + result.stderr).lower()
    assert "unexpected" in output or "extra" in output


def test_dry_run_rejects_a_tag_that_already_exists(tmp_path):
    clone_dir = _clone(tmp_path)
    next_version = _next_patch(__version__)
    subprocess.run(["git", "-C", str(clone_dir), "tag", "v" + next_version], check=True, capture_output=True, text=True)
    result = subprocess.run(
        ["bash", "scripts/release.sh", "--dry-run", next_version],
        cwd=str(clone_dir),
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "already exists" in result.stdout + result.stderr


def test_dry_run_releases_the_next_patch_version(tmp_path):
    clone_dir = _clone(tmp_path)
    next_version = _next_patch(__version__)
    changelog = clone_dir / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    changelog.write_text(
        text.replace("## [Unreleased]", "## [Unreleased]\n\n## [%s] - unreleased" % next_version, 1),
        encoding="utf-8",
    )
    subprocess.run(
        ["git", "-C", str(clone_dir), "commit", "-am", "Add changelog entry for the next patch"],
        check=True, capture_output=True, text=True,
    )
    result = subprocess.run(
        ["bash", "scripts/release.sh", "--dry-run", next_version],
        cwd=str(clone_dir),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("v" + next_version) in result.stdout + result.stderr
