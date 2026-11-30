"""The README rule table is documentation: keep it in sync with the actual rules."""
import os
import re

from harvester_reports.rules.base import all_rules

README = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")
ROW_RE = re.compile(r"^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|")


def _table_rows():
    rows = []
    in_table = False
    with open(README, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("| ID "):
                in_table = True
                continue
            if not in_table:
                continue
            if line.startswith("|----") or line.startswith("| ---"):
                continue
            if not line.startswith("|"):
                break
            m = ROW_RE.match(line)
            assert m, "unparsable README rule table row: %r" % line
            rows.append(m.groups())
    return rows


def test_readme_rule_table_matches_all_rules():
    rows = _table_rows()
    assert rows, "no rule rows found in the README table"
    rules = {r.id: r for r in all_rules()}
    assert {row[0] for row in rows} == set(rules)
    for rule_id, title, severity in rows:
        rule = rules[rule_id]
        assert title == rule.title, "README title for %s does not match the rule" % rule_id
        assert severity == rule.severity, "README severity for %s does not match the rule" % rule_id


def _readme():
    with open(README, encoding="utf-8") as fh:
        return fh.read()


def test_readme_documents_every_error_code():
    from harvester_reports.errors import ERROR_CODES
    text = _readme()
    api = text[text.index("## Library API"):]
    for code in ERROR_CODES:
        assert "`%s`" % code in api, code


def test_readme_documents_the_api_and_merge():
    text = _readme()
    for name in ("audit(", "merge(", "render_html(", "render_csv(", "render_json(", "AuditResult",
                 "ClusterAudit", "SourceError", "ConfigError", "HarvesterReportsError", "schema_version"):
        assert name in text, name
    assert "## Multi-cluster report" in text and "harvester-reports merge" in text

