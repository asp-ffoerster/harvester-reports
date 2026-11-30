"""Live mode must work with only the standard library and kubectl: no PyYAML required."""
import importlib
import sys


def _purge_harvester_reports(monkeypatch):
    for name in list(sys.modules):
        if name == "harvester_reports" or name.startswith("harvester_reports."):
            monkeypatch.delitem(sys.modules, name, raising=False)


def test_cli_imports_and_runs_a_live_audit_without_pyyaml(monkeypatch, tmp_path):
    _purge_harvester_reports(monkeypatch)
    monkeypatch.setitem(sys.modules, "yaml", None)

    cli = importlib.import_module("harvester_reports.cli")

    def fake_runner(args):
        return "{\"items\": []}"

    monkeypatch.setattr("harvester_reports.sources.live.make_runner", lambda *a, **k: fake_runner)
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("", encoding="utf-8")

    rc = cli.main(["audit", "--kubeconfig", str(kubeconfig), "--cluster-name", "demo", "--out", str(tmp_path)])
    assert rc == 1  # no VirtualMachine objects, but no ImportError either
    assert (tmp_path / "report.html").exists()


def test_bundle_mode_raises_a_clear_error_without_pyyaml(monkeypatch, tmp_path):
    _purge_harvester_reports(monkeypatch)
    monkeypatch.setitem(sys.modules, "yaml", None)

    bundle = importlib.import_module("harvester_reports.sources.bundle")
    try:
        bundle.load_bundle(str(tmp_path))
        assert False, "expected ImportError"
    except ImportError as exc:
        assert "PyYAML is required" in str(exc)


def test_config_mode_raises_a_clear_error_without_pyyaml(monkeypatch, tmp_path):
    _purge_harvester_reports(monkeypatch)
    monkeypatch.setitem(sys.modules, "yaml", None)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("dc_min_vcpu: 8\n", encoding="utf-8")

    config = importlib.import_module("harvester_reports.config")
    try:
        config.load_config(str(cfg_file))
        assert False, "expected ImportError"
    except ImportError as exc:
        assert "PyYAML is required" in str(exc)
