import json
import os

from harvester_reports.cli import main

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def test_audit_bundle_end_to_end(tmp_path):
    rc = main(["audit", "--bundle", FIXTURE, "--cluster-name", "demo", "--out", str(tmp_path)])
    assert rc == 0
    for name in ("report.html", "report.json", "vms.csv", "findings.csv"):
        assert (tmp_path / name).exists()
    doc = json.load(open(tmp_path / "report.json"))
    ids = {f["rule_id"] for f in doc["findings"]}
    assert {"HW-EMULATED-NIC", "HW-EMULATED-DISK", "WIN-HYPERV", "DC-SIZING", "AGENT-MISSING",
            "NAD-CONTAINER-IF", "MIGRATION-BANDWIDTH"} <= ids


def test_usage_error_without_source(tmp_path):
    try:
        rc = main(["audit", "--out", str(tmp_path)])
    except SystemExit as exc:
        rc = exc.code
    assert rc == 2


def test_live_audit_reports_missing_kubectl_cleanly(tmp_path, monkeypatch, capsys):
    from harvester_reports.errors import SourceError
    from harvester_reports.sources.live import KUBECTL_NOT_FOUND

    def fake_runner(args):
        raise SourceError(KUBECTL_NOT_FOUND, code="kubectl_missing")

    monkeypatch.setattr("harvester_reports.sources.live.make_runner", lambda *a, **k: fake_runner)
    rc = main(["audit", "--kubeconfig", "x", "--cluster-name", "demo", "--out", str(tmp_path)])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err.strip() == "error: " + KUBECTL_NOT_FOUND
    assert "Traceback" not in captured.err
