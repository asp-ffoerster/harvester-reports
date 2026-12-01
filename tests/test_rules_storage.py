"""0.4.0 storage, backup and Longhorn rules (research rules 10-13, 19)."""
from harvester_reports.config import DEFAULTS
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import all_rules

RULES = {r.id: r for r in all_rules()}
LH = "driver.longhorn.io"
NOW = "2026-11-20T00:00:00Z"
STORAGE_KINDS = ["PersistentVolumeClaim", "StorageClass", "VirtualMachineBackup", "LonghornVolume", "LonghornSetting"]


def run(rule_id, vms, cluster=None, cfg=None):
    return RULES[rule_id].check_fleet(vms, cluster or facts(), cfg or DEFAULTS)


def facts(**kw):
    base = dict(collected=list(STORAGE_KINDS), collected_at=NOW, settings_read=True, backup_target_set=True,
                harvester_settings={"csi-driver-config": '{"driver.longhorn.io": {}, "csi.vendor.example": {}}',
                                    "storage-network": '{"vlan": 20, "clusterNetwork": "storage", "range": "10.0.0.0/24"}'},
                longhorn_settings={"replica-soft-anti-affinity": "false", "storage-minimal-available-percentage": "25",
                                   "replica-auto-balance": "best-effort"})
    base.update(kw)
    return ClusterFacts(**base)


def disk(name, provisioner=LH, kind="disk", claim=None, mode="Block", replicas=3, robustness="healthy", boot=None):
    return {"name": name, "kind": kind, "bus": "virtio", "source": "persistentVolumeClaim", "claim": claim or name + "-pvc",
            "storage_class": "sc", "provisioner": provisioner, "volume_mode": mode,
            "replicas": replicas if provisioner == LH else None, "robustness": robustness if provisioner == LH else None,
            "boot_order": boot}


def backup(name, created, kind="backup", ready=True):
    return {"name": name, "type": kind, "ready": ready, "created": created}


def vm(name="v", **kw):
    base = dict(namespace="ns", name=name, os_family="linux", running=True, node="n1", vcpu=4, memory_gib=8)
    base.update(kw)
    return VMRecord(**base)


def sev(findings):
    return {f.target: f.severity for f in findings}


# ---- 10 BACKUP-COVERAGE ------------------------------------------------------------------------

def test_backup_coverage_per_vm():
    # disks on another CSI driver no longer land in the per-VM finding (see the fleet-level test below):
    # "external" (no Longhorn disk at all) now passes, "both" keeps only its own backup-recency finding
    vms = [vm("recent", disks=[disk("root")], backups=[backup("b", "2026-11-18T00:00:00Z")]),
           vm("old", disks=[disk("root")], backups=[backup("b", "2026-10-01T00:00:00Z"),
                                                    backup("s", "2026-11-19T00:00:00Z", kind="snapshot")]),
           vm("notready", disks=[disk("root")], backups=[backup("b", "2026-11-19T00:00:00Z", ready=False)]),
           vm("external", disks=[disk("root", provisioner="csi.vendor.example")], backups=[]),
           vm("both", disks=[disk("root"), disk("data", provisioner="csi.vendor.example")], backups=[]),
           vm("nodisk", disks=[{"name": "c", "kind": "disk", "source": "containerDisk", "claim": ""}]),
           vm("iso-only", disks=[disk("iso", kind="cdrom")], backups=[]),
           vm("unknown", disks=[disk("root")], backups=None)]
    findings, counts = run("BACKUP-COVERAGE", vms)
    assert sev(findings) == {"ns/old": "warning", "ns/notready": "warning", "ns/both": "warning",
                             "fleet/external-storage": "info"}
    both = [f for f in findings if f.target == "ns/both"][0].detail
    assert "no ready backup" in both and "csi.vendor.example" not in both
    ext = [f for f in findings if f.target == "fleet/external-storage"][0].detail
    assert "2 VM" in ext and "csi.vendor.example" in ext
    # per-vm: recent, external, nodisk, iso-only pass; old, notready, both finding; unknown na
    # fleet: backup-target pass, external-storage finding, csi-driver-config pass
    assert counts == {"pass": 4 + 2, "finding": 3 + 1, "na": 1}


def test_backup_coverage_cluster_settings():
    c = facts(backup_target_set=False, harvester_settings={"csi-driver-config": '{"driver.longhorn.io": {}}'})
    vms = [vm("a", disks=[disk("root"), disk("data", provisioner="csi.vendor.example")],
              backups=[backup("b", "2026-11-19T00:00:00Z")])]
    findings, counts = run("BACKUP-COVERAGE", vms, c)
    assert sev(findings) == {"settings/backup-target": "warning", "settings/csi-driver-config": "warning",
                             "fleet/external-storage": "info"}
    assert "csi.vendor.example" in [f for f in findings if f.target == "settings/csi-driver-config"][0].detail
    ext = [f for f in findings if f.target == "fleet/external-storage"][0].detail
    assert "1 VM" in ext and "csi.vendor.example" in ext


def test_backup_coverage_na_without_storage_or_settings():
    findings, counts = run("BACKUP-COVERAGE", [vm(disks=[disk("root")], backups=[])], ClusterFacts())
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 4}


def test_backup_coverage_na_when_storage_class_read_failed():
    # StorageClass failed to be read (only PersistentVolumeClaim is in collected): every disk's
    # provisioner resolves to None, so the backup-target and csi-driver-config fleet checks must
    # not conclude "no Longhorn disk" (false pass); they must say they don't know (na).
    c = facts(collected=["PersistentVolumeClaim", "VirtualMachineBackup", "LonghornVolume", "LonghornSetting"],
             backup_target_set=False)
    vms = [vm("x", disks=[disk("root", provisioner=None, replicas=None, robustness=None)], backups=[])]
    findings, counts = run("BACKUP-COVERAGE", vms, c)
    assert "settings/backup-target" not in sev(findings)
    assert "settings/csi-driver-config" not in sev(findings)
    # the per-vm part already resolved this correctly before the fix (kept as a regression check)
    assert counts["na"] >= 3


# ---- 11 SNAPSHOT-ACCUMULATION ----------------------------------------------------------------------

def test_snapshot_accumulation():
    many = [backup("s%d" % i, "2026-11-1%dT00:00:00Z" % (i % 10), kind="snapshot") for i in range(11)]
    vms = [vm("old", backups=[backup("s", "2026-09-01T00:00:00Z", kind="snapshot")]),
           vm("many", backups=many),
           vm("fresh", backups=[backup("s", "2026-11-19T00:00:00Z", kind="snapshot"), backup("b", "2025-01-01T00:00:00Z")]),
           vm("none", backups=[]), vm("unknown", backups=None)]
    findings, counts = run("SNAPSHOT-ACCUMULATION", vms)
    assert sev(findings) == {"ns/old": "info", "ns/many": "info"}
    assert "11 snapshots" in [f for f in findings if f.target == "ns/many"][0].detail
    assert counts == {"pass": 2, "finding": 2, "na": 1}


# ---- 12 LONGHORN-REDUNDANCY -----------------------------------------------------------------------

def test_longhorn_redundancy_per_vm():
    vms = [vm("root1", disks=[disk("root", replicas=1, boot=1), disk("data")]),
           vm("data1", disks=[disk("root", boot=1), disk("data", replicas=1)]),
           vm("first1", disks=[disk("root", replicas=1), disk("data")]),
           vm("degraded", disks=[disk("root", robustness="degraded")]),
           vm("faulted", disks=[disk("root", robustness="faulted")]),
           vm("ok", disks=[disk("root")]),
           vm("ext", disks=[disk("root", provisioner="csi.vendor.example")])]
    findings, counts = run("LONGHORN-REDUNDANCY", vms)
    assert sev(findings) == {"ns/root1": "critical", "ns/data1": "warning", "ns/first1": "critical",
                             "ns/degraded": "warning", "ns/faulted": "critical"}
    assert counts == {"pass": 2 + 1, "finding": 5, "na": 0}


def test_longhorn_settings():
    c = facts(longhorn_settings={"replica-soft-anti-affinity": "true", "storage-minimal-available-percentage": "5",
                                 "replica-auto-balance": "disabled"})
    findings, counts = run("LONGHORN-REDUNDANCY", [], c)
    assert sev(findings) == {"longhorn/replica-soft-anti-affinity": "warning",
                             "longhorn/storage-minimal-available-percentage": "warning",
                             "longhorn/replica-auto-balance": "info"}
    assert counts == {"pass": 0, "finding": 1, "na": 0}


def test_longhorn_rules_na_without_longhorn():
    c = facts(collected=["PersistentVolumeClaim", "StorageClass"], longhorn_settings={})
    findings, counts = run("LONGHORN-REDUNDANCY", [vm(disks=[disk("root", replicas=1)]), vm("x")], c)
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 3}


def test_longhorn_redundancy_na_when_storage_class_read_failed():
    # StorageClass failed to be read: every provisioner is None, so the per-VM check must not
    # treat "no resolved Longhorn disk" as a pass.
    c = facts(collected=["PersistentVolumeClaim", "VirtualMachineBackup", "LonghornVolume", "LonghornSetting"])
    findings, counts = run("LONGHORN-REDUNDANCY", [vm("x", disks=[disk("root", provisioner=None, replicas=None,
                                                                       robustness=None)])], c)
    assert sev(findings) == {}
    assert counts["na"] >= 1


def test_longhorn_redundancy_na_when_volume_and_class_replica_count_both_missing():
    # a Longhorn-provisioned disk whose LonghornVolume object is missing and whose storage class
    # carries no numberOfReplicas parameter: we cannot tell the replication level, so na, not pass.
    findings, counts = run("LONGHORN-REDUNDANCY", [vm("x", disks=[disk("root", replicas=None, robustness=None)])])
    assert sev(findings) == {}
    assert counts == {"pass": 0 + 1, "finding": 0, "na": 1}  # +1: the Longhorn settings part still passes


def test_longhorn_single_node_cluster_single_replica_is_info():
    c = facts(nodes=[{"name": "n1"}])
    findings, counts = run("LONGHORN-REDUNDANCY",
                           [vm("root1", disks=[disk("root", replicas=1, boot=1)]), vm("ok", disks=[disk("root")])], c)
    assert sev(findings) == {"ns/root1": "info"}
    assert "single-node cluster" in findings[0].detail
    assert counts == {"pass": 1 + 1, "finding": 1, "na": 0}


def test_longhorn_single_node_cluster_degraded_or_faulted_stay_escalated():
    c = facts(nodes=[{"name": "n1"}])
    findings, counts = run("LONGHORN-REDUNDANCY",
                           [vm("degraded", disks=[disk("root", robustness="degraded")]),
                            vm("faulted", disks=[disk("root", replicas=1, robustness="faulted", boot=1)])], c)
    assert sev(findings) == {"ns/degraded": "warning", "ns/faulted": "critical"}


# ---- 13 NO-STORAGE-NETWORK --------------------------------------------------------------------------

def test_no_storage_network():
    empty = facts(harvester_settings={"storage-network": ""})
    findings, counts = run("NO-STORAGE-NETWORK", [vm(disks=[disk("root")])], empty)
    assert sev(findings) == {"settings/storage-network": "warning"}
    findings, counts = run("NO-STORAGE-NETWORK", [vm(disks=[disk("root", provisioner="csi.vendor.example")])], empty)
    assert findings == [] and counts == {"pass": 1, "finding": 0, "na": 0}
    findings, counts = run("NO-STORAGE-NETWORK", [vm(disks=[disk("root")])])
    assert findings == [] and counts["pass"] == 1
    findings, counts = run("NO-STORAGE-NETWORK", [vm(disks=[disk("root")])], ClusterFacts())
    assert counts == {"pass": 0, "finding": 0, "na": 1}


# ---- 19 DISK-FILESYSTEM-MODE -------------------------------------------------------------------------

def test_disk_filesystem_mode():
    vms = [vm("fs", disks=[disk("root"), disk("data", mode="Filesystem")]),
           vm("block", disks=[disk("root")]),
           vm("iso", disks=[disk("iso", kind="cdrom", mode="Filesystem")]),
           vm("nodisk")]
    findings, counts = run("DISK-FILESYSTEM-MODE", vms)
    assert sev(findings) == {"ns/fs": "info"} and "data" in findings[0].detail
    assert counts == {"pass": 3, "finding": 0 + 1, "na": 0}
    findings, counts = run("DISK-FILESYSTEM-MODE", [vm("x", disks=[disk("root", mode=None, provisioner=None)])],
                           facts(collected=[]))
    assert counts == {"pass": 0, "finding": 0, "na": 1}
    # storage known, but this one disk's claim could not be resolved (PVC not found): na, not pass
    findings, counts = run("DISK-FILESYSTEM-MODE", [vm("x", disks=[disk("root", mode=None, provisioner=None)])])
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}


def test_rule_metadata():
    expected = {"BACKUP-COVERAGE": "warning", "SNAPSHOT-ACCUMULATION": "info", "LONGHORN-REDUNDANCY": "warning",
                "NO-STORAGE-NETWORK": "warning", "DISK-FILESYSTEM-MODE": "info"}
    for rule_id, severity in expected.items():
        assert RULES[rule_id].severity == severity and RULES[rule_id].references, rule_id
