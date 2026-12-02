"""Static checks of the guest-side PowerShell collector (no PowerShell needed to run them)."""
import os
import re

from harvester_reports.drivers import REQUIRED_COLUMNS, load_driver_csv

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts",
                      "collect-guest-drivers.ps1")
HEADER = "namespace,vm,driver_name,driver_version,driver_date"


def _text():
    with open(SCRIPT, "rb") as fh:
        raw = fh.read()
    # Windows PowerShell 5.1 reads a file without BOM in the ANSI code page: keep it ASCII
    assert all(b < 128 for b in raw), "non-ASCII byte in the PowerShell script"
    return raw.decode("ascii")


def test_header_matches_the_csv_loader(tmp_path):
    text = _text()
    assert "'%s'" % HEADER in text
    assert set(REQUIRED_COLUMNS) <= set(HEADER.split(","))
    sample = tmp_path / "d.csv"
    sample.write_text(HEADER + "\nprod,app01,SUSE Block Driver for Windows,2.6.0.24,2026-10-19\n")
    assert load_driver_csv(str(sample))[("prod", "app01")][0]["date"] == "2026-10-19"


def test_parameters_and_quickstart_are_documented():
    text = _text()
    for name in ("Namespace", "VmName", "OutFile", "NoHeader"):
        assert "[string]$%s" % name in text or "[switch]$%s" % name in text, name
        assert ".PARAMETER %s" % name in text, name
    assert "Quickstart" in text and "--drivers-csv" in text


def test_script_is_read_only():
    text = _text().lower()
    for verb in ("set-item", "remove-", "new-item", "invoke-expression", "iex ", "start-process", "restart-",
                 "stop-", "invoke-webrequest", "invoke-restmethod", "pnputil", "set-cim", "invoke-cimmethod",
                 "add-content", "out-file"):
        assert verb not in text, verb
    assert "win32_pnpsigneddriver" in text


def test_balanced_braces_and_parentheses():
    code = re.sub(r"<#.*?#>", "", _text(), flags=re.S)
    code = re.sub(r"'[^']*'", "''", code)
    for open_, close in ("{}", "()", "[]"):
        assert code.count(open_) == code.count(close), open_ + close


def _roles(name):
    import yaml
    path = os.path.join(os.path.dirname(SCRIPT), os.pardir, "examples", name)
    with open(path, encoding="utf-8") as fh:
        return [d for d in yaml.safe_load_all(fh) if d and d["kind"] in ("ClusterRole", "Role")]


def test_guest_driver_rbac_example_adds_only_pods_exec():
    (role,) = _roles("rbac-guest-drivers.yaml")
    assert role["rules"] == [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create", "get"]}]


def test_readonly_rbac_example_still_grants_no_exec():
    for role in _roles("rbac-readonly.yaml"):
        for rule in role["rules"]:
            assert not any("exec" in r for r in rule["resources"])
            assert "create" not in rule["verbs"]
