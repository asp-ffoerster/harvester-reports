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


def statuses(rule_id, vms, cluster=None, cfg=None):
    rule = FLEET_BY_ID[rule_id]
    findings, counts = rule.check_fleet(vms, cluster or ClusterFacts(), cfg or DEFAULTS)
    return [f.target for f in findings], counts


W25 = dict(os_name="Windows Server 2025 Standard", os_version_id="2022", os_kernel_release="26100")
W22 = dict(os_name="Windows Server 2022 Standard", os_version_id="2022", os_kernel_release="20348")
KV_READ = ClusterFacts(default_cpu_model="")


def test_vbs_nested_on_windows_2025_with_host_model():
    targets, counts = statuses("WIN-VBS-NESTED", [vm("a", **W25), vm("b", **W22)], KV_READ)
    assert targets == ["ns/a"] and counts == {"pass": 1, "finding": 1, "na": 0}


def test_vbs_nested_detects_windows_11_from_the_build_even_with_a_windows_10_name():
    w11 = vm("a", os_name="Windows 10 Pro", os_version_id="11", os_kernel_release="22631")
    assert statuses("WIN-VBS-NESTED", [w11], KV_READ)[0] == ["ns/a"]
    by_name = vm("b", os_name="Windows Server 2025 Datacenter")
    assert statuses("WIN-VBS-NESTED", [by_name], KV_READ)[0] == ["ns/b"]


def test_vbs_nested_hidden_vmx_or_named_model_passes():
    hidden = vm("a", cpu_features=[{"name": "vmx", "policy": "disable"}], **W25)
    named = vm("b", cpu_model="Skylake-Server", **W25)
    named_vmx = vm("c", cpu_model="Skylake-Server", cpu_features=[{"name": "vmx", "policy": "require"}], **W25)
    passthrough = vm("d", cpu_model="host-passthrough", **W25)
    targets, counts = statuses("WIN-VBS-NESTED", [hidden, named, named_vmx, passthrough], KV_READ)
    assert targets == ["ns/c", "ns/d"] and counts == {"pass": 2, "finding": 2, "na": 0}


def test_vbs_nested_uses_the_cluster_default_cpu_model():
    assert statuses("WIN-VBS-NESTED", [vm("a", **W25)], ClusterFacts(default_cpu_model="Skylake-Server"))[0] == []
    # KubeVirt not read and no model on the VM: the model is unknown
    assert statuses("WIN-VBS-NESTED", [vm("a", **W25)], ClusterFacts())[1] == {"pass": 0, "finding": 0, "na": 1}


def test_vbs_nested_na_when_the_os_version_or_os_is_unknown():
    _, counts = statuses("WIN-VBS-NESTED", [vm("a"), vm("b", os_family="unknown"), vm("c", os_family="linux")], KV_READ)
    assert counts == {"pass": 1, "finding": 0, "na": 2}


def test_vbs_nested_mixed_policies_need_both_extensions_safe():
    # Hiding only one extension does not protect a VM that could run on either vendor's hosts.
    only_vmx_hidden = vm("a", cpu_features=[{"name": "vmx", "policy": "disable"},
                                            {"name": "svm", "policy": "require"}], **W25)
    both_hidden = vm("b", cpu_features=[{"name": "vmx", "policy": "disable"},
                                        {"name": "svm", "policy": "forbid"}], **W25)
    # svm merely "optional" (not forced) does not defeat the protection from vmx being hidden.
    vmx_hidden_svm_optional = vm("c", cpu_features=[{"name": "vmx", "policy": "disable"},
                                                    {"name": "svm", "policy": "optional"}], **W25)
    targets, counts = statuses("WIN-VBS-NESTED", [only_vmx_hidden, both_hidden, vmx_hidden_svm_optional], KV_READ)
    assert targets == ["ns/a"] and counts == {"pass": 2, "finding": 1, "na": 0}


def test_dc_restore_rollback_lists_dc_candidates():
    # "app" is not a DC candidate: out of scope for this rule, counted as pass like the other
    # per-VM fleet rules (not na -- a fleet with zero DC candidates is still fully evaluated).
    vms = [vm("corp-dc01", is_dc=True, dc_candidate=True), vm("dc02", os_family="unknown", dc_candidate=True), vm("app")]
    targets, counts = statuses("DC-RESTORE-ROLLBACK", vms)
    assert targets == ["ns/corp-dc01", "ns/dc02"] and counts == {"pass": 1, "finding": 2, "na": 0}
    assert statuses("DC-RESTORE-ROLLBACK", [vm("app")])[1] == {"pass": 1, "finding": 0, "na": 0}


def test_shutdown_grace_uses_the_vm_value_then_kubevirts_default():
    vms = [vm("a", termination_grace_seconds=120), vm("b", termination_grace_seconds=3600), vm("c"),
           vm("d", os_family="linux", termination_grace_seconds=30)]
    # "c" has nothing in its spec and no VMI value: KubeVirt's own default (180 s) applies and is
    # below the threshold, regardless of whether the cluster setting is known.
    targets, counts = statuses("WIN-SHUTDOWN-GRACE", vms, ClusterFacts(default_grace_seconds=120))
    assert targets == ["ns/a", "ns/c"] and counts == {"pass": 2, "finding": 2, "na": 0}
    targets, counts = statuses("WIN-SHUTDOWN-GRACE", vms, ClusterFacts())
    assert targets == ["ns/a", "ns/c"] and counts == {"pass": 2, "finding": 2, "na": 0}
    cfg = dict(DEFAULTS, windows_min_grace_seconds=60)
    assert statuses("WIN-SHUTDOWN-GRACE", vms, ClusterFacts(default_grace_seconds=120), cfg)[0] == []


def test_shutdown_grace_prefers_the_running_vmi_value_over_the_vm_spec():
    running = vm("a", running=True, termination_grace_seconds=3600, vmi_termination_grace_seconds=60)
    stopped = vm("b", running=False, termination_grace_seconds=3600, vmi_termination_grace_seconds=60)
    targets, counts = statuses("WIN-SHUTDOWN-GRACE", [running, stopped])
    # running: the VMI's 60 s (what is actually in effect) wins over the VM spec's 3600 s and is a
    # finding; stopped: there is no running VMI, the VM spec's 3600 s applies and passes.
    assert targets == ["ns/a"] and counts == {"pass": 1, "finding": 1, "na": 0}


def test_shutdown_grace_cluster_setting_is_informational_only():
    none_set = vm("a", termination_grace_seconds=None, vmi_termination_grace_seconds=None)
    # a huge cluster setting does not change the outcome: it is never used to decide.
    assert statuses("WIN-SHUTDOWN-GRACE", [none_set], ClusterFacts(default_grace_seconds=99999))[0] == ["ns/a"]
    findings, _ = FLEET_BY_ID["WIN-SHUTDOWN-GRACE"].check_fleet(
        [none_set], ClusterFacts(default_grace_seconds=120), DEFAULTS)
    assert "180 s (KubeVirt default)" in findings[0].detail
    assert "default-vm-termination-grace-period-seconds=120" in findings[0].detail


def test_shutdown_grace_unknown_os_is_na():
    assert statuses("WIN-SHUTDOWN-GRACE", [vm("a", os_family="unknown", termination_grace_seconds=1)])[1]["na"] == 1


def test_win_reserved_memory_uses_reserved_memory_then_the_overhead_ratio():
    vms = [vm("a", memory_gib=16, reserved_memory_gib=0.1), vm("b", memory_gib=16, reserved_memory_gib=0.25),
           vm("c", memory_gib=8, reserved_memory_gib=0.1), vm("d", memory_gib=16, reserved_memory_gib=None),
           vm("e", os_family="linux", memory_gib=16, reserved_memory_gib=0.1),
           vm("f", os_family="unknown", memory_gib=16, reserved_memory_gib=0.1),
           vm("g", memory_gib=0.0, reserved_memory_gib=0.1)]
    # Settings were read (the ratio setting is simply absent here): the per-VM fallback applies.
    targets, counts = statuses("WIN-RESERVED-MEMORY", vms, ClusterFacts(settings_read=True))
    assert targets == ["ns/a"] and counts == {"pass": 3, "finding": 1, "na": 3}


def test_win_reserved_memory_settings_never_read_is_na():
    # Settings were never collected at all: the rule cannot tell whether the overhead ratio covers
    # the VM, so it is not evaluable rather than silently falling back to the per-VM check.
    low = vm("a", memory_gib=16, reserved_memory_gib=0.0)
    targets, counts = statuses("WIN-RESERVED-MEMORY", [low], ClusterFacts())
    assert targets == [] and counts == {"pass": 0, "finding": 0, "na": 1}
    findings, _ = FLEET_BY_ID["WIN-RESERVED-MEMORY"].check_fleet([low], ClusterFacts(), DEFAULTS)
    assert findings == []


def test_win_reserved_memory_ratio_explicitly_zero_is_a_finding_for_a_16gib_vm_with_no_reserve():
    vm0 = vm("a", memory_gib=16, reserved_memory_gib=0.0)
    targets, counts = statuses("WIN-RESERVED-MEMORY", [vm0], ClusterFacts(settings_read=True,
                                                                           additional_guest_memory_overhead_ratio=0.0))
    assert targets == ["ns/a"] and counts == {"pass": 0, "finding": 1, "na": 0}


def test_win_reserved_memory_covered_by_the_overhead_ratio_setting():
    # same VM that was a finding above: a positive ratio covers it and the detail names the setting.
    low = vm("a", memory_gib=16, reserved_memory_gib=0.1)
    targets, counts = statuses("WIN-RESERVED-MEMORY", [low], ClusterFacts(additional_guest_memory_overhead_ratio=1.5))
    assert targets == [] and counts == {"pass": 1, "finding": 0, "na": 0}
    findings, _ = FLEET_BY_ID["WIN-RESERVED-MEMORY"].check_fleet(
        [low], ClusterFacts(additional_guest_memory_overhead_ratio=1.5), DEFAULTS)
    assert findings == []


def test_win_reserved_memory_ratio_absent_or_zero_keeps_the_per_vm_logic_when_settings_were_read():
    low = vm("a", memory_gib=16, reserved_memory_gib=0.1)
    assert statuses("WIN-RESERVED-MEMORY", [low], ClusterFacts(settings_read=True))[0] == ["ns/a"]
    assert statuses("WIN-RESERVED-MEMORY", [low],
                    ClusterFacts(settings_read=True, additional_guest_memory_overhead_ratio=0.0))[0] == ["ns/a"]


def test_migration_network():
    assert statuses("MIGRATION-NETWORK", [], ClusterFacts(migration_network=""))[1] == {"pass": 0, "finding": 1, "na": 0}
    assert statuses("MIGRATION-NETWORK", [], ClusterFacts(migration_network='{"vlan":100}'))[1]["pass"] == 1
    assert statuses("MIGRATION-NETWORK", [], ClusterFacts())[1] == {"pass": 0, "finding": 0, "na": 1}


# ---- 0.6.0: driver entries collected through the guest agent ---------------------------------
def _agent(name, version, vendor=0x1af4, device=0x1042):
    return {"name": name, "version": version, "date": "", "vendor_id": vendor, "device_id": device,
            "source": "agent"}


def _sample_drivers():
    import os
    from harvester_reports.drivers import parse_guest_devices
    path = os.path.join(os.path.dirname(__file__), "fixtures", "guest-get-devices-ws2025.json")
    with open(path, encoding="utf-8") as fh:
        return parse_guest_devices(fh.read())


def test_driver_rules_on_a_real_guest_agent_reply():
    vms = [vm("a", drivers=_sample_drivers()), vm("b", drivers=_sample_drivers())]
    mix, mix_counts = run("DRIVER-MIX", vms)
    assert mix == [] and mix_counts == {"pass": 2, "finding": 0, "na": 0}
    old, old_counts = run("DRIVER-OUTDATED", vms)
    assert old == [] and old_counts == {"pass": 2, "finding": 0, "na": 0}


def test_driver_outdated_reports_one_line_per_family():
    vms = [vm("a", drivers=[_agent("SUSE Block Driver for Windows", "2.6.0.20"),
                            _agent("SUSE Block Driver for Windows #2", "2.6.0.20")])]
    old, _ = run("DRIVER-OUTDATED", vms)
    assert [f.detail for f in old] == ["SUSE Block Driver 2.6.0.20 < 2.6.0.24"]


def test_driver_mix_ignores_drivers_of_emulated_non_virtio_devices():
    # Neither VM has a VMDP or virtio driver entry to compare: not evaluable, not a silent pass.
    vms = [vm("a", drivers=[_agent("Intel(R) PRO/1000 MT Network Connection", "8.4.13.0", vendor=0x8086)]),
           vm("b", drivers=[_agent("Intel(R) PRO/1000 MT Network Connection", "8.3.0.0", vendor=0x8086)])]
    mix, counts = run("DRIVER-MIX", vms)
    assert mix == [] and counts == {"pass": 0, "finding": 0, "na": 2}


def test_driver_mix_is_evaluable_when_only_some_entries_are_emulated():
    # "a" has one emulated (ignored) entry and one meaningful VMDP entry: evaluable, not na.
    vms = [vm("a", drivers=[_agent("Intel(R) PRO/1000 MT Network Connection", "8.4.13.0", vendor=0x8086),
                            _agent("SUSE Network Driver for Windows", "2.6.1.51")])]
    mix, counts = run("DRIVER-MIX", vms)
    assert mix == [] and counts == {"pass": 1, "finding": 0, "na": 0}


def test_driver_mix_flags_a_non_suse_virtio_driver_by_vendor():
    vms = [vm("a", drivers=[_agent("VirtIO Balloon Driver", "100.1", device=0x1045)])]
    mix, counts = run("DRIVER-MIX", vms)
    assert [(f.target, f.detail) for f in mix] == [("ns/a", "VirtIO Balloon Driver 100.1")]
    assert counts["finding"] == 1


def test_vmdp_latest_covers_every_driver_of_vmdp_2_5_5_3():
    assert DEFAULTS["vmdp_latest"] == {
        "SUSE Network Driver": "2.6.1.51", "SUSE Block Driver": "2.6.0.24",
        "SUSE Bus/Balloon Driver": "2.6.0.14", "SUSE SCSI Driver": "1.0.1.18", "SUSE Serial Driver": "1.0.1.14"}
    older = [_agent("SUSE Bus/Balloon Driver for Windows", "2.6.0.10"), _agent("SUSE SCSI Driver for Windows", "1.0.1.9"),
             _agent("SUSE Serial Driver for Windows", "1.0.1.14")]
    old, _ = run("DRIVER-OUTDATED", [vm("a", drivers=older)])
    assert [f.detail for f in old] == ["SUSE Bus/Balloon Driver 2.6.0.10 < 2.6.0.14; SUSE SCSI Driver 1.0.1.9 < 1.0.1.18"]


def test_driver_outdated_na_when_no_entry_matches_a_known_family():
    # Agent data is present but none of it is a VMDP/virtio driver this rule can judge.
    vms = [vm("a", drivers=[_agent("Intel(R) PRO/1000 MT Network Connection", "8.4.13.0", vendor=0x8086)])]
    old, counts = run("DRIVER-OUTDATED", vms)
    assert old == [] and counts == {"pass": 0, "finding": 0, "na": 1}


def test_driver_outdated_skips_entries_with_an_empty_version():
    # An empty driver-version must not produce a false "X < latest" and must not count as a match
    # on its own: a VM with only such an entry is not evaluable.
    vms = [vm("a", drivers=[_agent("SUSE Block Driver for Windows", "")])]
    old, counts = run("DRIVER-OUTDATED", vms)
    assert old == [] and counts == {"pass": 0, "finding": 0, "na": 1}


def test_driver_outdated_passes_on_a_real_match_despite_an_unversioned_entry():
    vms = [vm("a", drivers=[_agent("SUSE Block Driver for Windows", ""),
                            _agent("SUSE Network Driver for Windows", "2.6.1.51")])]
    old, counts = run("DRIVER-OUTDATED", vms)
    assert old == [] and counts == {"pass": 1, "finding": 0, "na": 0}


def test_driver_mix_ignores_microsoft_drivers_of_qemu_platform_devices():
    # Real CSV from a Windows guest: QEMU PCI bridges and xHCI (vendor 0x1b36) run Microsoft inbox
    # drivers, which are not virtio drivers and must not be reported as non-SUSE virtio drivers.
    vms = [vm("a", drivers=[_agent("PCI-to-PCI Bridge", "10.0.26100.7309", vendor=0x1b36, device=0x000c),
                            _agent("USB xHCI Compliant Host Controller", "10.0.26100.32230", vendor=0x1b36, device=0x000d),
                            _agent("SUSE Block Driver for Windows", "2.6.0.24")])]
    mix, counts = run("DRIVER-MIX", vms)
    assert mix == [] and counts == {"pass": 1, "finding": 0, "na": 0}
