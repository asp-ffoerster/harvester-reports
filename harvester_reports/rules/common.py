"""Reference URLs and small helpers shared by vm_rules and fleet_rules."""
import datetime
import re

SUSE_WIN = "https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html"
KV_HW = "https://kubevirt.io/user-guide/compute/virtual_hardware/"
KV_MIG = "https://kubevirt.io/user-guide/compute/live_migration/"
KV_CPU_DEDICATED = "https://kubevirt.io/user-guide/compute/dedicated_cpu_resources/"
HV_MIG_NET = "https://docs.harvesterhci.io/v1.8/advanced/vm-migration-network"


def windows_scope(vm):
    """None when the VM is Windows (the rule applies); else the (status, detail) tuple for a VM
    out of scope: "na" when the OS family is unknown, "pass" for a confirmed non-Windows VM."""
    if vm.os_family == "unknown":
        return ("na", "OS unknown")
    return None if vm.os_family == "windows" else ("pass", "")


def counts(p=0, f=0, n=0):
    return {"pass": p, "finding": f, "na": n}


def evaluate(rule_id, severity, vms, check):
    """Run a per-VM check that needs cluster facts. check returns (status, detail) or
    (status, detail, severity) when a finding escalates or lowers the rule's severity."""
    from harvester_reports.rules.base import Finding
    findings, c = [], counts()
    for vm in vms:
        out = check(vm)
        status, detail = out[0], out[1]
        c[status] += 1
        if status == "finding":
            findings.append(Finding(rule_id, out[2] if len(out) > 2 else severity, "%s/%s" % vm.key, detail))
    return findings, c


def vm_nodes(cluster):
    """Nodes that can run VMs: Ready, schedulable and, when labels are known, KubeVirt-schedulable."""
    out = []
    for n in cluster.nodes:
        labels = n.get("labels")
        if n.get("ready") is False or n.get("unschedulable"):
            continue
        if labels and labels.get("kubevirt.io/schedulable") == "false":
            continue
        out.append(n)
    return out


def parse_json(value):
    """json.loads, None for an empty or unreadable value."""
    import json
    try:
        return json.loads(value) if value else None
    except ValueError:
        return None


def parse_time(value):
    """ISO 8601 UTC ("...Z", optional fraction) to an aware datetime, None when unreadable."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", str(value or ""))
    if not m:
        return None
    return datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)


def reference_time(cluster):
    """The capture time of the data (bundle name or live read), else now: ages are measured from it."""
    return parse_time(cluster.collected_at) or datetime.datetime.now(datetime.timezone.utc)
