"""Optional enrichment from the Prometheus of Rancher Monitoring."""
import json
import math
import re
import socket
import urllib.parse
import urllib.request
from typing import Callable, List, Optional

from harvester_reports.errors import make_error
from harvester_reports.rules.base import Result, Rule

QUERIES = {
    "cpu_throttle_ratio": ('sum by (namespace, pod) (rate(container_cpu_cfs_throttled_periods_total{container="compute"}[%(w)s]))'
                           ' / sum by (namespace, pod) (rate(container_cpu_cfs_periods_total{container="compute"}[%(w)s]))'),
    "vcpu_delay": "sum by (namespace, name) (rate(kubevirt_vmi_vcpu_delay_seconds_total[%(w)s]))",
    "rx_drops": "sum by (namespace, name) (increase(kubevirt_vmi_network_receive_packets_dropped_total[%(w)s]))",
}
LAUNCHER = re.compile(r"^virt-launcher-(?P<vm>.+)-[a-z0-9]{5}$")


def http_fetch(url: str, params: dict, token: Optional[str] = None, timeout: float = 60) -> dict:
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode(params))
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def _is_timeout(exc: Exception) -> bool:
    timeouts = (socket.timeout, TimeoutError)
    return isinstance(exc, timeouts) or isinstance(getattr(exc, "reason", None), timeouts)


def collect_metrics(vms, url: str, token: Optional[str], window: str,
                    fetch: Optional[Callable[[str, dict], dict]] = None, timeout: float = 60) -> List[dict]:
    """Fill vm.metrics; return structured errors (the token never appears in them)."""
    fetch = fetch or (lambda u, p: http_fetch(u, p, token, timeout))
    index = {vm.key: vm for vm in vms}
    errors = []
    for key, query in QUERIES.items():
        try:
            doc = fetch(url, {"query": query % {"w": window}})
        except Exception as exc:  # network or HTTP error: report and continue
            code = "metrics_timeout" if _is_timeout(exc) else "metrics_failed"
            errors.append(make_error(code, "prometheus %s: %s" % (key, exc)))
            continue
        for item in (doc.get("data") or {}).get("result") or []:
            m = item.get("metric") or {}
            name = m.get("name")
            if not name and m.get("pod"):
                match = LAUNCHER.match(m["pod"])
                name = match.group("vm") if match else None
            vm = index.get((m.get("namespace"), name))
            if vm is not None:
                vm.metrics[key] = float(item["value"][1])
    return errors


def _metric_rule(key, threshold_key, fmt):
    def check(vm, cfg):
        if key not in vm.metrics:
            return Result("na", "no metric")
        value = vm.metrics[key]
        if value is None or math.isnan(value) or math.isinf(value):
            return Result("na", "no metric")
        threshold = cfg.get(threshold_key)
        if threshold is not None and value > threshold:
            return Result("finding", fmt % value)
        return Result("pass", fmt % value)
    return check


METRIC_RULES = [
    Rule("MET-CPU-THROTTLE", "Compute container CPU throttling (measured)", "warning", "running VMs",
         "Throttling of the compute container slows the guest and QEMU's own threads.",
         "Add vCPU headroom or review CPU limits and overcommit.",
         False, [], check=_metric_rule("cpu_throttle_ratio", "metrics_throttle_warn", "throttled %.1f%% of periods")),
    Rule("MET-VCPU-DELAY", "vCPU waiting for host CPU (measured)", "warning", "running VMs",
         "vCPU delay is time the guest wanted to run but the host did not schedule it.",
         "Rebalance VMs across hosts or reduce CPU overcommit on the host.",
         False, [], check=_metric_rule("vcpu_delay", "metrics_vcpu_delay_warn", "%.3f s of delay per second")),
    Rule("MET-RX-DROPS", "Packets dropped towards the guest (measured)", "info", "running VMs",
         "Drops on the host side mean the guest receive queue was full.",
         "Enable multiqueue, check the guest driver and its receive buffers.",
         False, [], check=_metric_rule("rx_drops", "metrics_rx_drops_warn", "%.0f packets dropped in the window")),
]

METRICS_BY_ID = {r.id: r for r in METRIC_RULES}
