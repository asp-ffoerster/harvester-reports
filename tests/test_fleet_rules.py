from harvester_reports.config import DEFAULTS
from harvester_reports.drivers import apply_drivers, load_driver_csv
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.fleet_rules import FLEET_BY_ID


def run(rule_id, vms, cluster=None):
    return FLEET_BY_ID[rule_id].check_fleet(vms, cluster or ClusterFacts(), DEFAULTS)


def vm(name, **kw):
    base = dict(namespace="ns", name=name, os_family="windows", running=True, node="n1", vcpu=4, memory_gib=8)
    base.update(kw)
    return VMRecord(**base)


def test_dc_pair_without_anti_affinity():
    findings, counts = run("DC-ANTIAFFINITY", [vm("corp-dc01", is_dc=True), vm("corp-dc02", is_dc=True)])
    assert len(findings) == 1 and "corp-dc01" in findings[0].detail
    findings, _ = run("DC-ANTIAFFINITY", [vm("corp-dc01", is_dc=True, anti_affinity=True),
                                          vm("corp-dc02", is_dc=True, anti_affinity=True)])
    assert findings == []


def test_dc_lone_group_is_not_evaluable():
    findings, counts = run("DC-ANTIAFFINITY", [vm("corp-dc01", is_dc=True)])
    assert findings == []
    assert counts == {"pass": 0, "finding": 0, "na": 1}


def test_driver_mix_and_outdated(tmp_path):
    f = tmp_path / "d.csv"
    f.write_text("namespace,vm,driver_name,driver_version\n"
                 "ns,a,SUSE Network Driver for Windows,2.6.1.44\n"
                 "ns,b,SUSE Network Driver for Windows,2.6.1.51\n"
                 "ns,c,Red Hat VirtIO Ethernet Adapter,100.94.104.24200\n")
    vms = [vm("a"), vm("b"), vm("c")]
    apply_drivers(vms, load_driver_csv(str(f)))
    mix, _ = run("DRIVER-MIX", vms)
    assert any("SUSE Network Driver" in x.detail for x in mix)
    assert any(x.target == "ns/c" for x in mix)
    old, counts = run("DRIVER-OUTDATED", vms)
    assert [x.target for x in old] == ["ns/a"]


def test_driver_rules_na_without_data():
    findings, counts = run("DRIVER-MIX", [vm("a")])
    assert findings == [] and counts["na"] == 1


def test_driver_mix_counts_per_vm():
    # Case 1: "a" has two Red Hat drivers, "b" and "c" have same SUSE driver, "d" has no data
    # Expected: pass=2 (b,c), finding=1 (a), na=1 (d), and 2 findings (one per Red Hat driver)
    vms = [
        vm("a", drivers=[
            {"name": "Red Hat VirtIO Ethernet Adapter", "version": "100.1"},
            {"name": "Red Hat VirtIO SCSI controller", "version": "100.1"}
        ]),
        vm("b", drivers=[{"name": "SUSE Network Driver for Windows", "version": "2.6.1.51"}]),
        vm("c", drivers=[{"name": "SUSE Network Driver for Windows", "version": "2.6.1.51"}]),
        vm("d", drivers=[])
    ]
    findings, counts = run("DRIVER-MIX", vms)
    assert counts == {"pass": 2, "finding": 1, "na": 1}
    assert len(findings) == 2
    assert all(f.rule_id == "DRIVER-MIX" for f in findings)
    assert all("Red Hat" in f.detail for f in findings)

    # Case 2: "c" has a different SUSE driver version
    # Expected: pass=0 (all have findings now), finding=3 (a with 2 Red Hats, b and c for version mismatch), na=1
    vms[2] = vm("c", drivers=[{"name": "SUSE Network Driver for Windows", "version": "2.6.1.47"}])
    findings, counts = run("DRIVER-MIX", vms)
    assert counts == {"pass": 0, "finding": 3, "na": 1}
    assert len(findings) == 3


def test_cluster_rules():
    cluster = ClusterFacts(
        nodes=[{"name": "n1", "cpu": 16, "memory_gib": 64}],
        nads=[{"namespace": "ns", "name": "vlan10", "type": "bridge", "disable_container_interface": None}],
        migration_bandwidth="0")
    nad, _ = run("NAD-CONTAINER-IF", [], cluster)
    assert [x.target for x in nad] == ["ns/vlan10"]
    bw, _ = run("MIGRATION-BANDWIDTH", [], cluster)
    assert len(bw) == 1
    over, _ = run("NODE-OVERCOMMIT", [vm("a", vcpu=40, memory_gib=60)], cluster)
    assert over and over[0].target == "n1"


def test_overcommit_is_not_evaluable_without_vmi_data():
    cluster = ClusterFacts(nodes=[{"name": "n1", "cpu": 16, "memory_gib": 64}], vmi_read=False)
    findings, counts = run("NODE-OVERCOMMIT", [vm("a", vcpu=40, memory_gib=60)], cluster)
    assert findings == []
    assert counts["na"] == 1
    assert counts["pass"] == 0 and counts["finding"] == 0


def test_migration_bandwidth_unset_is_a_finding_not_na():
    findings, counts = run("MIGRATION-BANDWIDTH", [], ClusterFacts(migration_bandwidth=""))
    assert len(findings) == 1
    assert counts == {"pass": 0, "finding": 1, "na": 0}


def test_migration_bandwidth_zero_quantity_is_a_finding():
    findings, counts = run("MIGRATION-BANDWIDTH", [], ClusterFacts(migration_bandwidth="0Gi"))
    assert len(findings) == 1
    assert counts == {"pass": 0, "finding": 1, "na": 0}


def test_migration_bandwidth_not_read_is_na():
    findings, counts = run("MIGRATION-BANDWIDTH", [], ClusterFacts(migration_bandwidth=None))
    assert findings == []
    assert counts == {"pass": 0, "finding": 0, "na": 1}


def test_migration_bandwidth_positive_value_passes():
    findings, counts = run("MIGRATION-BANDWIDTH", [], ClusterFacts(migration_bandwidth="50Mi"))
    assert findings == []
    assert counts == {"pass": 1, "finding": 0, "na": 0}
