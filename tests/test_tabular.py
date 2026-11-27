from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.report.html import write_html
from harvester_reports.report.tabular import write_csv
from harvester_reports.rules.base import Finding, all_rules

META = {"cluster": "demo", "source": "bundle", "generated": "2026-01-01T00:00:00Z", "version": "0.1.0"}


def test_csv_formula_injection_is_escaped_in_vms_csv(tmp_path):
    vm = VMRecord(namespace="ns", name="=cmd|calc", os_name="+danger", cpu_model="-risk", node="@host")
    write_csv(str(tmp_path), [vm], [])
    text = (tmp_path / "vms.csv").read_text(encoding="utf-8")
    assert "'=cmd|calc" in text
    assert "'+danger" in text
    assert "'-risk" in text
    assert "'@host" in text


def test_csv_formula_injection_is_escaped_in_findings_csv(tmp_path):
    finding = Finding("HW-EMULATED-NIC", "critical", "=ns/cmd", "-evil detail")
    write_csv(str(tmp_path), [], [finding])
    text = (tmp_path / "findings.csv").read_text(encoding="utf-8")
    assert "'=ns/cmd" in text
    assert "'-evil detail" in text


def test_html_does_not_escape_formula_looking_cells(tmp_path):
    vm = VMRecord(namespace="ns", name="=cmd|calc")
    write_html(str(tmp_path), META, [vm], ClusterFacts(), [], {}, all_rules())
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "'=cmd|calc" not in html
    assert "=cmd|calc" in html
