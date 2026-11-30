"""Self-contained HTML report: no external script, stylesheet or font."""
import html
import os
import re
from collections import defaultdict

from harvester_reports.report.tabular import VM_COLUMNS, vm_row

CSS = """
:root{--pine:#0c322c;--jungle:#30ba78;--persimmon:#fe7c3f;--fog:#efefef;--waterhole:#2453ff;--mint:#90ebcd}
body{font-family:"SUSE",Poppins,system-ui,sans-serif;margin:0;color:var(--pine);background:#fff}
header{background:var(--pine);color:#fff;padding:1.6rem 2rem 1.2rem;border-bottom:6px solid var(--jungle)}
header h1{margin:0 0 .3rem;font-weight:600} header .meta{color:var(--mint);font-size:.9rem}
main{padding:1rem 2rem 2rem}
h2{color:var(--pine);border-left:6px solid var(--jungle);padding-left:.6rem;margin-top:2rem}
.kpis{display:flex;gap:1rem;margin:1rem 0;flex-wrap:wrap}
.kpi{background:var(--pine);color:#fff;padding:.8rem 1.2rem;border-radius:6px;min-width:8rem}
.kpi b{display:block;font-size:1.8rem;color:var(--jungle)}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem;font-size:.85rem}
th,td{border-bottom:1px solid #dcdcdc;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:var(--pine);color:#fff;position:sticky;top:0}
tr:nth-child(even) td{background:var(--fog)}
.critical{color:#fff;background:var(--persimmon);padding:0 .4rem;border-radius:3px;font-weight:bold}
.warning{color:var(--pine);background:#ffd8c2;padding:0 .4rem;border-radius:3px;font-weight:bold}
.info{color:#fff;background:var(--waterhole);padding:0 .4rem;border-radius:3px}
details{margin:.4rem 0;border:1px solid #dcdcdc;border-left:4px solid var(--jungle);border-radius:4px;padding:.4rem .8rem}
summary{cursor:pointer} code{background:var(--fog);padding:0 .2rem}
a{color:var(--waterhole)} input{padding:.4rem;width:20rem;margin:.5rem 0;border:1px solid var(--pine);border-radius:4px}
.scroll{overflow-x:auto}
"""
FILTER_JS = """
function f(){var q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('#vms tbody tr').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(q)>=0?'':'none';});}
"""
ORDER = {"critical": 0, "warning": 1, "info": 2}
CODE_RE = re.compile(r"`([^`]+)`")


def e(x) -> str:
    return html.escape(str(x))


def md_code(text) -> str:
    """Escape text, then turn `backtick pairs` into <code>...</code>; lone backticks stay as-is."""
    return CODE_RE.sub(lambda m: "<code>%s</code>" % m.group(1), e(text))


def vm_cell(v) -> str:
    """Render a VM table cell: booleans as yes/no, everything else escaped as usual."""
    if isinstance(v, bool):
        return "yes" if v else "no"
    return e(v)


def write_html(out_dir, meta, vms, cluster, findings, counts, rules) -> None:
    by_rule = defaultdict(list)
    for f in findings:
        by_rule[f.rule_id].append(f)
    sev_total = defaultdict(int)
    for f in findings:
        sev_total[f.severity] += 1
    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><title>VM audit: %s</title>"
             "<style>%s</style><script>%s</script></head><body>" % (e(meta["cluster"]), CSS, FILTER_JS)]
    parts.append("<header><h1>VM hardware and performance audit</h1><div class='meta'>Cluster %s, source %s, "
                 "Harvester %s, generated %s, harvester-reports %s</div></header><main>"
                 % (e(meta["cluster"]), e(meta["source"]), e(cluster.version or "unknown"),
                    e(meta["generated"]), e(meta["version"])))
    parts.append("<div class='kpis'><div class='kpi'><b>%d</b>VMs</div><div class='kpi'><b>%d</b>critical</div>"
                 "<div class='kpi'><b>%d</b>warning</div><div class='kpi'><b>%d</b>info</div></div>"
                 % (len(vms), sev_total["critical"], sev_total["warning"], sev_total["info"]))
    if cluster.errors:
        parts.append("<details open><summary>Data not collected (%d)</summary><ul>%s</ul></details>"
                     % (len(cluster.errors), "".join("<li>%s</li>" % e(x["message"]) for x in cluster.errors)))
    def rule_bucket(rule):
        c = counts.get(rule.id, {"pass": 0, "finding": 0, "na": 0})
        if c["finding"]:
            return 0
        if c["pass"]:
            return 1
        return 2  # only "na": nothing was evaluable for this rule

    parts.append("<h2>Findings by rule</h2>")
    for rule in sorted(rules, key=lambda r: (ORDER[r.severity], rule_bucket(r), r.id)):
        c = counts.get(rule.id, {"pass": 0, "finding": 0, "na": 0})
        items = by_rule.get(rule.id, [])
        parts.append("<details%s><summary><span class='%s'>%s</span> %s: %s "
                     "(%d finding, %d pass, %d not evaluable)</summary>"
                     % (" open" if items and rule.severity == "critical" else "", rule.severity, e(rule.severity.upper()),
                        e(rule.id), e(rule.title), c["finding"], c["pass"], c["na"]))
        parts.append("<p><b>Why.</b> %s</p><p><b>Fix.</b> %s</p><p><b>Restart needed.</b> %s</p>"
                     % (md_code(rule.rationale), md_code(rule.fix), "yes" if rule.restart else "no"))
        if rule.references:
            parts.append("<p><b>References.</b> %s</p>" % ", ".join("<a href='%s'>%s</a>" % (e(u), e(u)) for u in rule.references))
        if items:
            parts.append("<table><tr><th>Target</th><th>Detail</th></tr>%s</table>"
                         % "".join("<tr><td>%s</td><td>%s</td></tr>" % (e(f.target), e(f.detail)) for f in items))
        parts.append("</details>")
    parts.append("<h2>Virtual machines</h2><input id='q' placeholder='Filter VMs' oninput='f()'>")
    parts.append("<div class='scroll'><table id='vms'><thead><tr>%s</tr></thead><tbody>"
                 % "".join("<th>%s</th>" % e(c) for c in VM_COLUMNS))
    for vm in vms:
        row = vm_row(vm)
        parts.append("<tr>%s</tr>" % "".join("<td>%s</td>" % vm_cell(row[c]) for c in VM_COLUMNS))
    parts.append("</tbody></table></div></main></body></html>")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as fh:
        fh.write("".join(parts))
