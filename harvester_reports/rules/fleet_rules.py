import re
from collections import defaultdict

from harvester_reports.drivers import version_tuple
from harvester_reports.model import parse_quantity_gib
from harvester_reports.rules.base import Finding, Rule

NAD_ISSUE = "https://github.com/harvester/harvester/issues/10653"
BW_ISSUE = "https://github.com/harvester/harvester/issues/10482"
VMDP = "https://github.com/SUSE/vmdp/releases"
AFFINITY = "https://kubevirt.io/user-guide/compute/node_assignment/"


def _counts(p=0, f=0, n=0):
    return {"pass": p, "finding": f, "na": n}


def _dc_pairs(vms, cluster, cfg):
    groups = defaultdict(list)
    for vm in vms:
        if vm.is_dc:
            stem = re.sub(r"\d+", "#", vm.name)
            groups[(vm.namespace, stem)].append(vm)
    findings, p, n = [], 0, 0
    for (ns, _), members in groups.items():
        if len(members) < 2:
            n += 1  # no pair to compare: not evaluable
            continue
        if all(m.anti_affinity for m in members):
            p += 1
            continue
        names = ", ".join(sorted(m.name for m in members))
        nodes = {m.node for m in members if m.node}
        detail = names + (" (currently on the same host)" if len(nodes) == 1 and len(members) > 1 else "")
        findings.append(Finding("DC-ANTIAFFINITY", "warning", "%s/%s" % (ns, members[0].name), detail))
    return findings, _counts(p, len(findings), n)


def _family(name):
    if "Red Hat" in name:
        return "non-SUSE virtio driver"
    return re.sub(r"\s*#\d+$", "", name)


def _driver_mix(vms, cluster, cfg):
    with_data = [vm for vm in vms if vm.drivers]
    if not with_data:
        return [], _counts(n=len(vms))
    versions = defaultdict(set)
    findings = []
    vms_with_findings = set()
    for i, vm in enumerate(with_data):
        for d in vm.drivers:
            fam = _family(d["name"])
            if fam == "non-SUSE virtio driver":
                findings.append(Finding("DRIVER-MIX", "info", "%s/%s" % vm.key, "%s %s" % (d["name"], d["version"])))
                vms_with_findings.add(i)
            else:
                versions[fam].add(d["version"])
    for fam, vers in versions.items():
        if len(vers) > 1:
            findings.append(Finding("DRIVER-MIX", "info", "fleet",
                                    "%s: %s" % (fam, ", ".join(sorted(vers, key=version_tuple)))))
            # Mark all VMs using this family as having findings
            for i, vm in enumerate(with_data):
                for d in vm.drivers:
                    if _family(d["name"]) == fam:
                        vms_with_findings.add(i)
    pass_count = len(with_data) - len(vms_with_findings)
    finding_count = len(vms_with_findings)
    na_count = len(vms) - len(with_data)
    return findings, _counts(pass_count, finding_count, na_count)


def _driver_outdated(vms, cluster, cfg):
    findings, p, n = [], 0, 0
    for vm in vms:
        if not vm.drivers:
            n += 1
            continue
        old = []
        for d in vm.drivers:
            for fam, latest in cfg["vmdp_latest"].items():
                if fam in d["name"] and version_tuple(d["version"]) < version_tuple(latest):
                    old.append("%s %s < %s" % (fam, d["version"], latest))
        if old:
            findings.append(Finding("DRIVER-OUTDATED", "info", "%s/%s" % vm.key, "; ".join(old)))
        else:
            p += 1
    return findings, _counts(p, len(findings), n)


def _nad(vms, cluster, cfg):
    bridges = [n for n in cluster.nads if n["type"] == "bridge"]
    findings = [Finding("NAD-CONTAINER-IF", "warning", "%s/%s" % (n["namespace"], n["name"]),
                        "bridge network without disableContainerInterface")
                for n in bridges if not n["disable_container_interface"]]
    return findings, _counts(len(bridges) - len(findings), len(findings), 0 if cluster.nads else 1)


def _bandwidth(vms, cluster, cfg):
    value = cluster.migration_bandwidth
    if value is None:
        return [], _counts(n=1)
    if value == "" or parse_quantity_gib(value) == 0:
        return [Finding("MIGRATION-BANDWIDTH", "info", "kubevirt",
                        "bandwidthPerMigration=%r: QEMU applies its default cap" % value)], _counts(f=1)
    return [], _counts(p=1)


def _overcommit(vms, cluster, cfg):
    if not cluster.nodes or not cluster.vmi_read:
        return [], _counts(n=1)
    load = defaultdict(lambda: [0, 0.0])
    for vm in vms:
        if vm.running and vm.node:
            load[vm.node][0] += vm.vcpu
            load[vm.node][1] += vm.memory_gib
    findings = []
    for node in cluster.nodes:
        vcpu, mem = load.get(node["name"], [0, 0.0])
        vr = vcpu / node["cpu"] if node["cpu"] else 0
        mr = mem / node["memory_gib"] if node["memory_gib"] else 0
        if vr > cfg["node_vcpu_ratio_warn"] or mr > cfg["node_memory_ratio_warn"]:
            findings.append(Finding("NODE-OVERCOMMIT", "info", node["name"],
                                    "%d vCPU on %g threads (%.1fx), %.0f GiB guest memory on %.0f GiB (%.0f%%)"
                                    % (vcpu, node["cpu"], vr, mem, node["memory_gib"], mr * 100)))
    return findings, _counts(len(cluster.nodes) - len(findings), len(findings))


FLEET_RULES = [
    Rule("DC-ANTIAFFINITY", "Domain controller pair without anti-affinity", "warning", "domain controller pairs",
         "Both DCs of a domain can land on the same host and fail together.",
         "Add a podAntiAffinity rule on a shared label to the VMs of each DC pair.",
         False, [AFFINITY], check_fleet=_dc_pairs),
    Rule("DRIVER-MIX", "Mixed guest driver versions", "info", "Windows fleet (driver CSV)",
         "Mixed VMDP levels make incidents hard to reproduce; non-SUSE virtio drivers are outside the VMDP support scope.",
         "Standardise on one VMDP release and pin it in the VM templates.",
         False, [VMDP], check_fleet=_driver_mix),
    Rule("DRIVER-OUTDATED", "Guest driver older than the latest known release", "info", "Windows VMs (driver CSV)",
         "Fixes only help the VMs running them.",
         "Upgrade VMDP in the guest (a guest reboot is enough).",
         False, [VMDP], check_fleet=_driver_outdated),
    Rule("NAD-CONTAINER-IF", "Bridge network without disableContainerInterface", "warning", "cluster",
         "During live migration the VM MAC address moves several times, causing connectivity loss.",
         "Add \"disableContainerInterface\": true to the bridge NAD config (see the issue for the procedure).",
         False, [NAD_ISSUE], check_fleet=_nad),
    Rule("MIGRATION-BANDWIDTH", "Migration bandwidth not set", "info", "cluster",
         "With bandwidthPerMigration unset or 0, migrations run at QEMU's default cap whatever the link speed.",
         "Set an explicit bandwidthPerMigration in the kubevirt-migration setting.",
         False, [BW_ISSUE], check_fleet=_bandwidth),
    Rule("NODE-OVERCOMMIT", "Host overcommit above thresholds", "info", "cluster",
         "High vCPU or memory overcommit on a host increases vCPU wait and the risk of memory pressure.",
         "Rebalance VMs or review the overcommit-config setting.",
         False, [], check_fleet=_overcommit),
]

FLEET_BY_ID = {r.id: r for r in FLEET_RULES}
