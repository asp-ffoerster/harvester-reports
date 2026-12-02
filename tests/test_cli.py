import json
import os

from harvester_reports.cli import main

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def test_cluster_name_defaults_to_cluster_when_not_given(tmp_path):
    rc = main(["audit", "--bundle", FIXTURE, "--out", str(tmp_path)])
    assert rc == 0
    with open(tmp_path / "report.json", encoding="utf-8") as fh:
        doc = json.load(fh)
    assert doc["clusters"][0]["name"] == "cluster"


def test_drivers_csv_cluster_column_is_filtered_by_cluster_name(tmp_path):
    f = tmp_path / "drivers.csv"
    f.write_text("cluster,namespace,vm,driver_name,driver_version\n"
                 "demo,demo,win-sql,SUSE Block Driver for Windows,2.6.0.20\n"
                 "other,demo,win-sql,SUSE Block Driver for Windows,9.9.9.9\n")
    rc = main(["audit", "--bundle", FIXTURE, "--cluster-name", "demo", "--drivers-csv", str(f),
              "--out", str(tmp_path / "out")])
    assert rc == 0
    with open(tmp_path / "out" / "report.json", encoding="utf-8") as fh:
        doc = json.load(fh)
    vm = next(v for v in doc["clusters"][0]["vms"] if v["name"] == "win-sql")
    assert [d["version"] for d in vm["drivers"]] == ["2.6.0.20"]


def test_audit_bundle_end_to_end(tmp_path):
    rc = main(["audit", "--bundle", FIXTURE, "--cluster-name", "demo", "--out", str(tmp_path)])
    assert rc == 0
    for name in ("report.html", "report.json", "vms.csv", "findings.csv"):
        assert (tmp_path / name).exists()
    with open(tmp_path / "report.json", encoding="utf-8") as fh:
        doc = json.load(fh)
    assert doc["schema_version"] == 1 and doc["clusters"][0]["name"] == "demo"
    ids = {f["rule_id"] for f in doc["clusters"][0]["findings"]}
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
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("", encoding="utf-8")
    rc = main(["audit", "--kubeconfig", str(kubeconfig), "--cluster-name", "demo", "--out", str(tmp_path / "out")])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err.strip() == "error: " + KUBECTL_NOT_FOUND
    assert "Traceback" not in captured.err


def test_audit_files_match_the_renderers(tmp_path):
    from harvester_reports import AuditResult, render_csv, render_html
    assert main(["audit", "--bundle", FIXTURE, "--cluster-name", "demo", "--out", str(tmp_path)]) == 0
    with open(tmp_path / "report.json", encoding="utf-8") as fh:
        result = AuditResult.from_dict(json.load(fh))
    assert (tmp_path / "report.html").read_text(encoding="utf-8") == render_html(result)
    with open(tmp_path / "vms.csv", newline="", encoding="utf-8") as fh:
        assert fh.read() == render_csv(result)["vms.csv"]


def test_merge_end_to_end(tmp_path, capsys):
    a, b, out = tmp_path / "a", tmp_path / "b", tmp_path / "m"
    assert main(["audit", "--bundle", FIXTURE, "--cluster-name", "demo", "--out", str(a)]) == 0
    assert main(["audit", "--bundle", FIXTURE, "--cluster-name", "demo2", "--out", str(b)]) == 0
    rc = main(["merge", str(a / "report.json"), str(b / "report.json"), "--out", str(out)])
    assert rc == 0
    for name in ("report.html", "report.json", "vms.csv", "findings.csv"):
        assert (out / name).exists()
    with open(out / "report.json", encoding="utf-8") as fh:
        doc = json.load(fh)
    assert [c["name"] for c in doc["clusters"]] == ["demo", "demo2"]
    assert "2 clusters" in (out / "report.html").read_text(encoding="utf-8")


def test_merge_with_a_real_0_1_0_report_on_disk(tmp_path):
    legacy = os.path.join(os.path.dirname(__file__), "fixtures", "report-0.1.0.json")
    current = tmp_path / "current"
    assert main(["audit", "--bundle", FIXTURE, "--cluster-name", "current", "--out", str(current)]) == 0
    out = tmp_path / "m"
    rc = main(["merge", legacy, str(current / "report.json"), "--out", str(out)])
    assert rc == 0
    with open(out / "report.json", encoding="utf-8") as fh:
        doc = json.load(fh)
    assert [c["name"] for c in doc["clusters"]] == ["legacy", "current"]


def test_merge_duplicate_names_prints_error(tmp_path, capsys):
    a = tmp_path / "a"
    assert main(["audit", "--bundle", FIXTURE, "--cluster-name", "demo", "--out", str(a)]) == 0
    capsys.readouterr()
    rc = main(["merge", str(a / "report.json"), str(a / "report.json"), "--out", str(tmp_path / "m")])
    assert rc == 1
    err = capsys.readouterr().err
    assert err.startswith("error: ") and "demo" in err and "Traceback" not in err


def test_merge_unreadable_report_prints_error_without_content(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json hidden-content", encoding="utf-8")
    rc = main(["merge", str(bad), str(tmp_path / "missing.json"), "--out", str(tmp_path / "m")])
    assert rc == 1
    err = capsys.readouterr().err
    assert err.startswith("error: ") and "hidden-content" not in err


def test_cli_error_path_for_a_missing_bundle(tmp_path, capsys):
    rc = main(["audit", "--bundle", str(tmp_path / "nope"), "--out", str(tmp_path / "o")])
    assert rc == 1
    err = capsys.readouterr().err
    assert err.startswith("error: ") and "Traceback" not in err


def test_cli_bad_config_prints_error(tmp_path, capsys):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("- a list\n", encoding="utf-8")
    rc = main(["audit", "--bundle", FIXTURE, "--config", str(cfg), "--out", str(tmp_path / "o")])
    assert rc == 1
    assert capsys.readouterr().err.startswith("error: ")


def test_cli_unknown_config_key_prints_a_warning_line(tmp_path, capsys):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("unknown_key: 1\n", encoding="utf-8")
    rc = main(["audit", "--bundle", FIXTURE, "--config", str(cfg), "--out", str(tmp_path / "o")])
    assert rc == 0
    err = capsys.readouterr().err
    assert "warning: " in err and "unknown_key" in err


def test_cli_partial_errors_are_printed_as_warnings(tmp_path, capsys, monkeypatch):
    import subprocess

    def fake_run(cmd, **kwargs):
        if "nodes" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Forbidden")
        return subprocess.CompletedProcess(cmd, 0, stdout='{"items": []}', stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("", encoding="utf-8")
    main(["audit", "--kubeconfig", str(kubeconfig), "--no-guest", "--out", str(tmp_path / "out")])
    assert "warning: Node: Forbidden" in capsys.readouterr().err
