import re
from collections import defaultdict

from harvester_reports.drivers import version_tuple
from harvester_reports.model import parse_quantity_gib
from harvester_reports.rules.base import Finding, Rule

NAD_ISSUE = "https://github.com/harvester/harvester/issues/10653"
BW_ISSUE = "https://github.com/harvester/harvester/issues/10482"
VMDP = "https://github.com/SUSE/vmdp/releases"
AFFINITY = "https://kubevirt.io/user-guide/compute/node_assignment/"
MS_CG = "https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/"
MS_HVCI = "https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity"
KV_HW = "https://kubevirt.io/user-guide/compute/virtual_hardware/"
MS_VDC = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/virtualized-domain-controllers-hyper-v"
MS_USN = "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/detect-and-recover-from-usn-rollback"
KV_RESTORE = "https://kubevirt.io/user-guide/storage/snapshot_restore_api/"
HV_SETTINGS_GRACE = "https://docs.harvesterhci.io/v1.8/advanced/index#default-vm-termination-grace-period-seconds"
HV_SETTINGS_OVERHEAD = "https://docs.harvesterhci.io/v1.8/advanced/index#additional-guest-memory-overhead-ratio"
SUSE_WIN = "https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html"
KV_WIN_PREF = "https://github.com/kubevirt/common-instancetypes/tree/main/preferences/windows"
HV_MIG_NET = "https://docs.harvesterhci.io/v1.8/advanced/vm-migration-network"
KV_MIG = "https://kubevirt.io/user-guide/compute/live_migration/"

VIRT_EXTENSIONS = ("vmx", "svm")
HOST_MODELS = ("host-model", "host-passthrough")
FIRST_VBS_DEFAULT_BUILD = 22000  # Windows 11 and Windows Server 2025 (26100); Server 2022 is 20348
WIN_RESERVED_MIN_GIB = 0.25  # 256 MiB
WIN_RESERVED_ABOVE_GIB = 8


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



def _per_vm(rule_id, severity, vms, check):
    """Run a per-VM check that needs cluster facts; check returns (status, detail)."""
    findings, c = [], _counts()
    for vm in vms:
        status, detail = check(vm)
        c[status] += 1
        if status == "finding":
            findings.append(Finding(rule_id, severity, "%s/%s" % vm.key, detail))
    return findings, c


def _windows_out_of_scope(vm):
    if vm.os_family == "unknown":
        return ("na", "OS unknown")
    return None if vm.os_family == "windows" else ("pass", "")


def _vbs_default_windows(vm):
    """True for Windows 11 / Server 2025 and later, False for older, None when the version is unknown.
    The build number wins: the guest agent can report a Windows 11 guest as "Windows 10"."""
    m = re.match(r"\d+", vm.os_kernel_release)
    if m:
        return int(m.group()) >= FIRST_VBS_DEFAULT_BUILD
    if not vm.os_name and not vm.os_version_id:
        return None
    return bool(re.search(r"2025|Windows 11", vm.os_name)) or vm.os_version_id in ("2025", "11")


def _vbs_nested(vms, cluster, cfg):
    def check(vm):
        out = _windows_out_of_scope(vm)
        if out:
            return out
        modern = _vbs_default_windows(vm)
        if modern is None:
            return ("na", "Windows version unknown")
        if not modern:
            return ("pass", "")
        model = vm.cpu_model
        if not model:
            if cluster.default_cpu_model is None:
                return ("na", "CPU model unknown")
            model = cluster.default_cpu_model or "host-model"
        policies = {f.get("name"): f.get("policy") for f in vm.cpu_features if f.get("name") in VIRT_EXTENSIONS}
        if any(p in ("disable", "forbid") for p in policies.values()):
            return ("pass", "")
        if model in HOST_MODELS or any(p in ("require", "force", "optional") for p in policies.values()):
            return ("finding", "%s, CPU model %s exposes virtualization extensions" % (vm.os_name or "Windows", model))
        return ("pass", "")
    return _per_vm("WIN-VBS-NESTED", "warning", vms, check)


def _dc_restore(vms, cluster, cfg):
    findings = [Finding("DC-RESTORE-ROLLBACK", "info", "%s/%s" % vm.key,
                        "domain controller" if vm.is_dc else "name matches a domain controller pattern, OS unknown")
                for vm in vms if vm.dc_candidate]
    return findings, _counts(f=len(findings), n=0 if findings else 1)


def _shutdown_grace(vms, cluster, cfg):
    def check(vm):
        out = _windows_out_of_scope(vm)
        if out:
            return out
        if vm.termination_grace_seconds is not None:
            value, origin = vm.termination_grace_seconds, "VM spec"
        elif cluster.default_grace_seconds is not None:
            value, origin = cluster.default_grace_seconds, "default-vm-termination-grace-period-seconds"
        else:
            return ("na", "grace period unknown")
        if value < cfg["windows_min_grace_seconds"]:
            return ("finding", "%d s (%s)" % (value, origin))
        return ("pass", "")
    return _per_vm("WIN-SHUTDOWN-GRACE", "warning", vms, check)


def _win_reserved_memory(vms, cluster, cfg):
    def check(vm):
        out = _windows_out_of_scope(vm)
        if out:
            return out
        if vm.memory_gib == 0:
            return ("na", "memory unknown")
        if vm.memory_gib <= WIN_RESERVED_ABOVE_GIB:
            return ("pass", "")
        ratio = cluster.additional_guest_memory_overhead_ratio
        if ratio:
            return ("pass", "covered by additional-guest-memory-overhead-ratio=%g" % ratio)
        if vm.reserved_memory_gib is None:
            return ("na", "reserved memory unknown")
        if vm.reserved_memory_gib < WIN_RESERVED_MIN_GIB - 1e-9:
            return ("finding", "%g GiB guest memory, %.0f MiB reserved" % (vm.memory_gib, vm.reserved_memory_gib * 1024))
        return ("pass", "")
    return _per_vm("WIN-RESERVED-MEMORY", "warning", vms, check)


def _migration_network(vms, cluster, cfg):
    if cluster.migration_network is None:
        return [], _counts(n=1)
    if not cluster.migration_network.strip():
        return [Finding("MIGRATION-NETWORK", "info", "settings",
                        "vm-migration-network is empty: migrations share the management network")], _counts(f=1)
    return [], _counts(p=1)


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
    Rule("WIN-VBS-NESTED", "Windows 11 / Server 2025 guest may run VBS nested", "warning",
         "Windows 11 and Windows Server 2025 VMs",
         "Credential Guard is on by default on domain-joined Windows Server 2025 (and Windows 11), which starts "
         "virtualization-based security: when the vCPU exposes VMX/SVM, Windows runs under its own hypervisor "
         "nested in KVM, and HVCI without MBEC support falls back to a slow mode.",
         "In the guest, check Win32_DeviceGuard (VirtualizationBasedSecurityStatus 2 = running). If VBS is not "
         "required, disable it by Group Policy, or hide the extension: "
         "spec.template.spec.domain.cpu.features: [{name: vmx, policy: disable}] (svm on AMD hosts).",
         True, [MS_CG, MS_HVCI, KV_HW], check_fleet=_vbs_nested),
    Rule("DC-RESTORE-ROLLBACK", "Domain controller restored from a VM snapshot or backup rolls back AD", "info",
         "domain controllers",
         "KubeVirt exposes no VM-Generation ID, so a domain controller cannot detect that it was restored from a "
         "VM snapshot or backup: it keeps its invocation ID and causes a USN rollback in the domain.",
         "Back up domain controllers with AD-aware system state backups; restore a DC from a VM backup only "
         "isolated, as a non-authoritative restore, or demote and repromote it. Watch for event 2095.",
         False, [MS_VDC, MS_USN, KV_RESTORE], check_fleet=_dc_restore),
    Rule("WIN-SHUTDOWN-GRACE", "Windows VM shutdown grace period below the threshold", "warning", "Windows VMs",
         "When the grace period expires the VM is powered off; Windows installing updates at shutdown can take "
         "longer than Harvester's default of 120 s. The upstream KubeVirt Windows preference uses 3600 s.",
         "Set spec.template.spec.terminationGracePeriodSeconds: 3600 on Windows VMs; the Harvester setting "
         "default-vm-termination-grace-period-seconds only applies to a VM created or updated after the setting "
         "is changed, so an existing VM needs terminationGracePeriodSeconds set in its spec (or an update).",
         True, [HV_SETTINGS_GRACE, KV_WIN_PREF], check_fleet=_shutdown_grace),
    Rule("WIN-RESERVED-MEMORY", "Windows VM above 8 GiB with less than 256 MiB reserved memory", "warning",
         "Windows VMs above 8 GiB",
         "The SUSE documentation warns that a Windows VM with more than 8 GiB and not enough reserved memory "
         "can crash without warning; the reserved memory is the pod memory left to QEMU outside the guest.",
         "Set 256 to 512 MiB of reserved memory on the VM (annotation harvesterhci.io/reservedMemory, "
         "Advanced Options in the UI); guest memory becomes limits.memory minus that value. Not needed when the "
         "additional-guest-memory-overhead-ratio setting is in use: it adds the same memory overhead to every VM.",
         True, [SUSE_WIN, HV_SETTINGS_OVERHEAD], check_fleet=_win_reserved_memory),
    Rule("MIGRATION-NETWORK", "No dedicated VM migration network", "info", "cluster",
         "Without vm-migration-network, live migrations run on the management network shared with the control "
         "plane (and with storage traffic when no storage network is set): large migrations converge slower "
         "and compete with cluster traffic.",
         "Configure the vm-migration-network setting on a dedicated cluster network and VLAN.",
         False, [HV_MIG_NET, KV_MIG], check_fleet=_migration_network),
]

FLEET_BY_ID = {r.id: r for r in FLEET_RULES}
