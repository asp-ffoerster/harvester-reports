import csv
import json
import os

from harvester_reports.config import DEFAULTS
from harvester_reports.model import build_model
from harvester_reports.report.html import write_html
from harvester_reports.report.tabular import write_csv, write_json
from harvester_reports.rules.base import all_rules, run_rules
from harvester_reports.sources.bundle import load_bundle

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
META = {"cluster": "demo", "source": "bundle", "generated": "2026-01-01T00:00:00Z", "version": "0.1.0"}


def build(tmp_path):
    vms, cluster = build_model(load_bundle(FIXTURE), DEFAULTS)
    findings, counts = run_rules(vms, cluster, DEFAULTS)
    write_csv(str(tmp_path), vms, findings)
    write_json(str(tmp_path), META, vms, cluster, findings, counts)
    write_html(str(tmp_path), META, vms, cluster, findings, counts, all_rules())
    return findings


def test_tabular_outputs(tmp_path):
    findings = build(tmp_path)
    rows = list(csv.DictReader(open(tmp_path / "vms.csv")))
    assert {r["name"] for r in rows} == {"win-dc01", "win-legacy", "linux-app"}
    assert "nic_models" in rows[0]
    frows = list(csv.DictReader(open(tmp_path / "findings.csv")))
    assert len(frows) == len(findings)
    doc = json.load(open(tmp_path / "report.json"))
    assert doc["meta"]["cluster"] == "demo" and len(doc["vms"]) == 3


def test_html_is_self_contained_and_escaped(tmp_path):
    build(tmp_path)
    html = open(tmp_path / "report.html", encoding="utf-8").read()
    assert "<script src=" not in html and "<link " not in html
    assert "HW-EMULATED-NIC" in html and "win-legacy" in html
    assert "WIN-HYPERV" in html
    assert "\u2014" not in html and "\u2192" not in html


def test_html_scroll_wrapper_and_code_rendering(tmp_path):
    build(tmp_path)
    html = open(tmp_path / "report.html", encoding="utf-8").read()
    assert "<div class='scroll'>" in html
    assert "<code>bus: virtio</code>" in html


def test_html_findings_by_rule_order(tmp_path):
    build(tmp_path)
    html = open(tmp_path / "report.html", encoding="utf-8").read()
    assert html.index("AGENT-MISSING") < html.index("MET-CPU-THROTTLE")


def test_html_vm_table_booleans_as_yes_no(tmp_path):
    build(tmp_path)
    html = open(tmp_path / "report.html", encoding="utf-8").read()
    assert ">yes<" in html or ">no<" in html
    assert ">True<" not in html
