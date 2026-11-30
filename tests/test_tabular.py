from harvester_reports import AuditResult, ClusterAudit, render_csv, render_html
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import Finding


def _result(vms=(), findings=()):
    c = ClusterAudit(name="demo", source="bundle", harvester_version=None, vms=list(vms), cluster=ClusterFacts(),
                     findings=list(findings), counts={}, errors=[])
    return AuditResult("0.1.0", "2026-01-01T00:00:00Z", [], [c])


def test_csv_formula_injection_is_escaped_in_vms_csv():
    vm = VMRecord(namespace="ns", name="=cmd|calc", os_name="+danger", cpu_model="-risk", node="@host")
    text = render_csv(_result(vms=[vm]))["vms.csv"]
    assert "'=cmd|calc" in text
    assert "'+danger" in text
    assert "'-risk" in text
    assert "'@host" in text


def test_csv_formula_injection_is_escaped_in_findings_csv():
    finding = Finding("HW-EMULATED-NIC", "critical", "=ns/cmd", "-evil detail")
    text = render_csv(_result(findings=[finding]))["findings.csv"]
    assert "'=ns/cmd" in text
    assert "'-evil detail" in text


def test_csv_cluster_name_is_escaped_too():
    r = _result()
    r.clusters[0].name = "=evil"
    r.clusters[0].vms = [VMRecord(namespace="ns", name="a")]
    assert "'=evil" in render_csv(r)["vms.csv"]


def test_html_does_not_escape_formula_looking_cells():
    html = render_html(_result(vms=[VMRecord(namespace="ns", name="=cmd|calc")]))
    assert "'=cmd|calc" not in html
    assert "=cmd|calc" in html
