"""Self-contained HTML report: no external script, stylesheet, font or image."""
import html
import re
from collections import defaultdict

from harvester_reports.report.tabular import VM_COLUMNS, vm_row

CSS = """
:root{--pine:#0c322c;--jungle:#30ba78;--persimmon:#fe7c3f;--fog:#efefef;--waterhole:#2453ff;--mint:#90ebcd}
body{font-family:"SUSE",Poppins,system-ui,sans-serif;margin:0;color:var(--pine);background:#fff}
header{background:var(--pine);color:#fff;padding:1.6rem 2rem 1.2rem;border-bottom:6px solid var(--jungle)}
header h1{margin:0 0 .3rem;font-weight:600} header .meta{color:var(--mint);font-size:.9rem}
section.cluster .meta{color:#555;font-size:.9rem}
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
# The filter box only exists when scripts run: without JS no dead control is shown.
FILTER_JS = """
(function(){var t=document.getElementById('vms');if(!t){return;}
var q=document.createElement('input');q.placeholder='Filter VMs';q.setAttribute('aria-label','Filter VMs');
var w=t.parentNode;w.parentNode.insertBefore(q,w);
q.addEventListener('input',function(){var v=q.value.toLowerCase();
t.querySelectorAll('tbody tr').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(v)>=0?'':'none';});});})();
"""
ORDER = {"critical": 0, "warning": 1, "info": 2}
CODE_RE = re.compile(r"`([^`]+)`")


def e(x) -> str:
    return html.escape(str(x))


def md_code(text) -> str:
    """Escape text, then turn `backtick pairs` into <code>...</code>; lone backticks stay as-is."""
    return CODE_RE.sub(lambda m: "<code>%s</code>" % m.group(1), e(text))


def reference_link(u) -> str:
    """A reference is a clickable link only for http(s); anything else is plain escaped text
    (a rule reference can come from a deserialised report, never trust its scheme)."""
    text = str(u)
    if text.startswith("http://") or text.startswith("https://"):
        return "<a href='%s'>%s</a>" % (e(text), e(text))
    return e(text)


def vm_cell(v) -> str:
    """Render a VM table cell: booleans as yes/no, everything else escaped as usual."""
    if isinstance(v, bool):
        return "yes" if v else "no"
    return e(v)


def _kpis(n_vms, findings) -> str:
    sev = defaultdict(int)
    for f in findings:
        sev[f.severity] += 1
    return ("<div class='kpis'><div class='kpi'><b>%d</b>VMs</div><div class='kpi'><b>%d</b>critical</div>"
            "<div class='kpi'><b>%d</b>warning</div><div class='kpi'><b>%d</b>info</div></div>"
            % (n_vms, sev["critical"], sev["warning"], sev["info"]))


def _cluster_section(c) -> str:
    out = ["<section class='cluster'><h2>Cluster %s</h2><div class='meta'>Source %s, Harvester %s</div>"
           % (e(c.name), e(c.source), e(c.harvester_version or "unknown"))]
    out.append(_kpis(len(c.vms), c.findings))
    if c.errors:
        out.append("<details open><summary>Data not collected (%d)</summary><ul>%s</ul></details>"
                   % (len(c.errors), "".join("<li>%s</li>" % e(x.get("message", "")) for x in c.errors)))
    out.append("</section>")
    return "".join(out)


def _rules_section(result, multi) -> str:
    counts, by_rule = {}, defaultdict(list)
    for c in result.clusters:
        for rule_id, rc in c.counts.items():
            total = counts.setdefault(rule_id, {"pass": 0, "finding": 0, "na": 0})
            for k in total:
                total[k] += rc.get(k, 0)
        for f in c.findings:
            by_rule[f.rule_id].append((c.name, f))

    def count(rule):
        return counts.get(rule["id"], {"pass": 0, "finding": 0, "na": 0})

    def bucket(rule):
        c = count(rule)
        if c["finding"]:
            return 0
        if c["pass"]:
            return 1
        return 2  # only "na": nothing was evaluable for this rule

    out = ["<h2>Findings by rule</h2>"]
    for rule in sorted(result.rules, key=lambda r: (ORDER.get(r["severity"], 9), bucket(r), r["id"])):
        c, items, sev = count(rule), by_rule.get(rule["id"], []), rule["severity"]
        out.append("<details%s><summary><span class='%s'>%s</span> %s: %s "
                   "(%d finding, %d pass, %d not evaluable)</summary>"
                   % (" open" if items and sev == "critical" else "", e(sev), e(sev.upper()),
                      e(rule["id"]), e(rule["title"]), c["finding"], c["pass"], c["na"]))
        out.append("<p><b>Why.</b> %s</p><p><b>Fix.</b> %s</p><p><b>Restart needed.</b> %s</p>"
                   % (md_code(rule.get("rationale", "")), md_code(rule.get("fix", "")),
                      "yes" if rule.get("restart") else "no"))
        if rule.get("references"):
            out.append("<p><b>References.</b> %s</p>"
                       % ", ".join(reference_link(u) for u in rule["references"]))
        if items:
            head = "<th>Cluster</th>" if multi else ""
            out.append("<table><tr>%s<th>Target</th><th>Detail</th></tr>%s</table>" % (head, "".join(
                "<tr>%s<td>%s</td><td>%s</td></tr>" % ("<td>%s</td>" % e(name) if multi else "", e(f.target), e(f.detail))
                for name, f in items)))
        out.append("</details>")
    return "".join(out)


def _vm_table(result) -> str:
    out = ["<h2>Virtual machines</h2><div class='scroll'><table id='vms'><thead><tr><th>cluster</th>%s</tr></thead><tbody>"
           % "".join("<th>%s</th>" % e(c) for c in VM_COLUMNS)]
    for c in result.clusters:
        for vm in c.vms:
            row = vm_row(vm)
            out.append("<tr><td>%s</td>%s</tr>" % (e(c.name), "".join("<td>%s</td>" % vm_cell(row[k]) for k in VM_COLUMNS)))
    out.append("</tbody></table></div>")
    return "".join(out)


def render_html(result) -> str:
    """One self-contained page for one or more clusters; readable with scripts disabled."""
    n = len(result.clusters)
    multi = n > 1
    title = e(result.clusters[0].name) if n == 1 else "%d clusters" % n
    all_findings = [f for c in result.clusters for f in c.findings]
    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><title>VM audit: %s</title>"
             "<style>%s</style></head><body>" % (title, CSS)]
    parts.append("<header><h1>VM hardware and performance audit</h1><div class='meta'>%d cluster%s (%s), "
                 "generated %s, harvester-reports %s</div></header><main>"
                 % (n, "s" if n != 1 else "", ", ".join(e(c.name) for c in result.clusters),
                    e(result.generated_at), e(result.tool_version)))
    parts.append(_kpis(sum(len(c.vms) for c in result.clusters), all_findings))
    parts.extend(_cluster_section(c) for c in result.clusters)
    parts.append(_rules_section(result, multi))
    parts.append(_vm_table(result))
    parts.append("</main><script>%s</script></body></html>" % FILTER_JS)
    return "".join(parts)
