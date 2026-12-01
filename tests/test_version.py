import re

from harvester_reports import __version__
from harvester_reports.cli import main


def test_version_is_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert capsys.readouterr().out.strip() == "harvester-reports " + __version__


def test_changelog_has_current_version():
    with open("CHANGELOG.md", encoding="utf-8") as fh:
        text = fh.read()
    assert "## [%s]" % __version__ in text
