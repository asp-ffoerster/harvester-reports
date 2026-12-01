"""0.4.0 Windows and SQL Server rules (research rules 9, 16, 17, 20, 24)."""
from harvester_reports.config import DEFAULTS
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import all_rules

RULES = {r.id: r for r in all_rules()}


def run(rule_id, vms, cluster=None):
    return RULES[rule_id].check_fleet(vms, cluster or ClusterFacts(), DEFAULTS)


def vm(name="v", **kw):
    base = dict(namespace="ns", name=name, os_family="windows", running=True, node="n1", vcpu=4, memory_gib=8)
    base.update(kw)
    return VMRecord(**base)


def sev(findings):
    return {f.target: f.severity for f in findings}


def test_out_of_scope_and_unknown_os_for_every_windows_rule():
    for rule_id in ("WIN-MEMORY-HOTPLUG-NO-DRIVER", "WIN-SQL-SOCKET-LIMIT", "WIN-SQL-64LP-NUMA",
                    "WIN-TPM-NOT-PERSISTENT", "WIN-LEFTOVER-DEVICES"):
        _, counts = run(rule_id, [vm("lin", os_family="linux", sockets=8, vcpu=96, inputs=[{"type": "tablet", "bus": "usb"}]),
                                  vm("unk", os_family="unknown")])
        assert counts == {"pass": 1, "finding": 0, "na": 1}, rule_id


# ---- 9 WIN-MEMORY-HOTPLUG-NO-DRIVER ------------------------------------------------------------

def test_memory_hotplug_levels():
    # a pending change (requested but not yet reflected in guestCurrent) and the mere possibility of
    # hotplug (maxGuest above guest memory, true for almost every VM under the LiveUpdate rollout) are
    # no longer reported: only memory actually hot-added, or a HotMemoryChange condition, is a finding
    vms = [vm("added", memory_at_boot_gib=32, memory_current_gib=40, memory_max_guest_gib=128),
           vm("pending", memory_at_boot_gib=8, memory_current_gib=8, memory_requested_gib=16, memory_max_guest_gib=32),
           vm("change", memory_at_boot_gib=8, memory_current_gib=8, hot_memory_change=True),
           vm("possible", memory_at_boot_gib=8, memory_current_gib=8, memory_max_guest_gib=32),
           vm("fixed", memory_at_boot_gib=8, memory_current_gib=8, memory_max_guest_gib=8),
           vm("units", memory_gib=62.5, memory_at_boot_gib=62.5, memory_current_gib=61.03515625,
              memory_max_guest_gib=62.5)]
    findings, counts = run("WIN-MEMORY-HOTPLUG-NO-DRIVER", vms)
    assert sev(findings) == {"ns/added": "critical", "ns/change": "critical"}
    assert counts == {"pass": 4, "finding": 2, "na": 0}


def test_memory_hotplug_stopped_vm():
    findings, counts = run("WIN-MEMORY-HOTPLUG-NO-DRIVER", [vm("s", running=False), vm("m", running=False, memory_max_guest_gib=32)])
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 1}


# ---- 16 WIN-SQL-SOCKET-LIMIT, 17 WIN-SQL-64LP-NUMA --------------------------------------------------

def test_sql_socket_limit():
    findings, counts = run("WIN-SQL-SOCKET-LIMIT", [vm("one", sockets=1), vm("two", sockets=2), vm("six", sockets=6)])
    assert sev(findings) == {"ns/two": "info", "ns/six": "warning"}
    assert counts == {"pass": 1, "finding": 2, "na": 0}


def test_sql_64_logical_processors_without_numa():
    vms = [vm("big", vcpu=72), vm("numa", vcpu=72, numa=True), vm("small", vcpu=64)]
    findings, counts = run("WIN-SQL-64LP-NUMA", vms)
    assert sev(findings) == {"ns/big": "critical"} and counts == {"pass": 2, "finding": 1, "na": 0}


# ---- 20 WIN-TPM-NOT-PERSISTENT ------------------------------------------------------------------------

def test_tpm_and_secure_boot_on_recent_windows():
    vms = [vm("none", os_kernel_release="22000", firmware="efi", secure_boot=True),
           vm("eph", os_kernel_release="26100", firmware="efi", secure_boot=True, tpm="ephemeral"),
           vm("bios", os_name="Windows 11 Pro", tpm="persistent"),
           vm("ok", os_kernel_release="26100", firmware="efi", secure_boot=True, tpm="persistent"),
           # Server 2022 (build 20348) is in scope for WIN-VBS-NESTED but out of scope here: TPM is persistent
           # enough a concern only from Windows 11 / Server 2025 on
           vm("server2022", os_kernel_release="20348"),
           vm("old", os_kernel_release="17763"),
           vm("unknown")]
    findings, counts = run("WIN-TPM-NOT-PERSISTENT", vms)
    assert sev(findings) == {"ns/none": "info", "ns/eph": "info", "ns/bios": "info"}
    assert "no TPM" in [f for f in findings if f.target == "ns/none"][0].detail
    assert "non-persistent" in [f for f in findings if f.target == "ns/eph"][0].detail
    assert "Secure Boot" in [f for f in findings if f.target == "ns/bios"][0].detail
    assert counts == {"pass": 3, "finding": 3, "na": 1}


# ---- 24 WIN-LEFTOVER-DEVICES ------------------------------------------------------------------------

def test_leftover_devices():
    # the USB tablet is never flagged: Harvester adds it to every VM by default
    disks = [{"name": "root", "kind": "disk", "source": "persistentVolumeClaim", "claim": "root"},
             {"name": "iso", "kind": "cdrom", "source": "persistentVolumeClaim", "claim": "win-iso"},
             {"name": "vmdp", "kind": "cdrom", "source": "containerDisk", "claim": ""},
             {"name": "ci", "kind": "disk", "source": "cloudInitNoCloud", "claim": ""}]
    findings, counts = run("WIN-LEFTOVER-DEVICES", [vm("x", disks=disks, inputs=[{"type": "tablet", "bus": "usb"}]),
                                                    vm("tablet-only", disks=disks[:1], inputs=[{"type": "tablet", "bus": "usb"}]),
                                                    vm("clean", disks=disks[:1])])
    assert sev(findings) == {"ns/x": "info"}
    detail = findings[0].detail
    assert "USB tablet" not in detail and "iso" in detail and "vmdp" in detail and "root" not in detail
    assert counts == {"pass": 2, "finding": 1, "na": 0}


def test_rule_metadata():
    expected = {"WIN-MEMORY-HOTPLUG-NO-DRIVER": "warning", "WIN-SQL-SOCKET-LIMIT": "warning",
                "WIN-SQL-64LP-NUMA": "critical", "WIN-TPM-NOT-PERSISTENT": "info", "WIN-LEFTOVER-DEVICES": "info"}
    for rule_id, severity in expected.items():
        r = RULES[rule_id]
        assert r.severity == severity and r.references and r.scope.startswith("Windows"), rule_id
