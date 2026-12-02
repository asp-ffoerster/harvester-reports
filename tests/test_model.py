import os

import pytest

from harvester_reports.config import DEFAULTS, load_config
from harvester_reports.model import build_model, parse_cpu, parse_quantity_gib
from harvester_reports.snapshot import Snapshot
from harvester_reports.sources.bundle import load_bundle

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


def _snap_with_vm(vm, vmi=None):
    snap = Snapshot(source="test")
    snap.add("VirtualMachine", [vm])
    if vmi:
        snap.add("VirtualMachineInstance", [vmi])
    return snap


def model():
    return build_model(load_bundle(FIXTURE), DEFAULTS)


def by_name(vms):
    return {v.name: v for v in vms}


def test_quantities():
    assert parse_quantity_gib("4Gi") == 4
    assert parse_quantity_gib("512Mi") == 0.5
    assert parse_cpu("125m") == 0.125
    assert parse_cpu("2") == 2


def test_quantity_extended_units_and_notations():
    assert parse_quantity_gib("1Pi") == 1024 ** 2
    assert parse_quantity_gib("1Ei") == 1024 ** 3
    assert parse_quantity_gib("2k") == pytest.approx(2e3 / 1024 ** 3)
    assert parse_quantity_gib("2P") == pytest.approx(2e15 / 1024 ** 3)
    assert parse_quantity_gib("2E") == pytest.approx(2e18 / 1024 ** 3)
    assert parse_quantity_gib("500m") == pytest.approx(500e-3 / 1024 ** 3)
    assert parse_quantity_gib("1e3") == pytest.approx(1e3 / 1024 ** 3)


def test_cpu_tolerates_nano_and_micro_suffixes():
    assert parse_cpu("500000000n") == pytest.approx(0.5)
    assert parse_cpu("500u") == pytest.approx(0.0005)


def test_vm_records():
    vms, cluster = model()
    v = by_name(vms)
    dc = v["win-dc01"]
    assert dc.os_family == "windows" and dc.vcpu == 2 and dc.memory_gib == 4
    assert dc.is_dc and dc.hyperv == set() and dc.timers == {}
    assert dc.cpu_limit == 2 and dc.cpu_request == 0.125
    assert dc.agent_connected is True and dc.node == "node-a"
    legacy = v["win-legacy"]
    assert legacy.nics[0]["model"] == "e1000" and legacy.vmware_origin
    assert [d["bus"] for d in legacy.disks if d["kind"] == "disk"] == ["sata"]
    assert "relaxed" in legacy.hyperv and legacy.timers["hpet"] == {"present": False}
    assert legacy.agent_connected is False
    app = v["linux-app"]
    assert app.os_family == "linux" and app.multiqueue and app.vcpu == 16


def test_cluster_facts():
    _, cluster = model()
    assert [n["name"] for n in cluster.nodes] == ["node-a", "node-b", "node-c", "node-d"]
    assert cluster.nodes[0]["cpu"] == 16
    assert cluster.migration_bandwidth == "0"
    assert cluster.overcommit["cpu"] == 1600
    assert cluster.version == "v1.8.2"
    assert cluster.nads[0]["disable_container_interface"] is None
    assert cluster.vmi_read is True


def test_vmi_read_is_false_when_no_vmi_kind_was_collected():
    snap = Snapshot(source="test")
    _, cluster = build_model(snap, DEFAULTS)
    assert cluster.vmi_read is False


def test_migration_bandwidth_unset_is_empty_string_not_none():
    snap = Snapshot(source="test")
    snap.add("KubeVirt", [{"metadata": {"name": "kubevirt"}, "spec": {"configuration": {"migrations": {}}}}])
    _, cluster = build_model(snap, DEFAULTS)
    assert cluster.migration_bandwidth == ""


def test_migration_bandwidth_none_when_kubevirt_not_read():
    snap = Snapshot(source="test")
    _, cluster = build_model(snap, DEFAULTS)
    assert cluster.migration_bandwidth is None


def test_cpu_topology_tolerates_explicit_null_values():
    vm = {"metadata": {"namespace": "ns", "name": "app"},
          "spec": {"template": {"spec": {"domain": {"cpu": {"sockets": None, "cores": 2, "threads": None}}}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    r = vms[0]
    assert r.sockets == 1 and r.cores == 2 and r.threads == 1


def test_memory_falls_back_to_limits_when_no_guest_or_request_memory():
    vm = {"metadata": {"namespace": "ns", "name": "app"},
          "spec": {"template": {"spec": {"domain": {"resources": {"limits": {"memory": "8Gi"}}}}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    assert vms[0].memory_gib == 8


def test_win_timers_tolerates_a_null_timer_value():
    from harvester_reports.rules.vm_rules import RULES_BY_ID

    vm = {"metadata": {"namespace": "ns", "name": "win1", "labels": {"harvesterhci.io/os": "windows"}},
          "spec": {"template": {"spec": {"domain": {"clock": {"timer": {"hpet": None}}}}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    result = RULES_BY_ID["WIN-TIMERS"].check(vms[0], DEFAULTS)
    assert result.status == "finding"


def test_hyperv_feature_explicitly_disabled_counts_as_missing():
    vm = {"metadata": {"namespace": "ns", "name": "app"},
          "spec": {"template": {"spec": {"domain": {"features": {"hyperv": {
              "relaxed": {"enabled": False}, "vapic": {}}}}}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    assert "relaxed" not in vms[0].hyperv
    assert "vapic" in vms[0].hyperv


def test_malformed_vm_does_not_abort_the_whole_build():
    good = {"metadata": {"namespace": "ns", "name": "ok"}, "spec": {"template": {"spec": {}}}}
    broken = {"metadata": {"namespace": "ns", "name": "broken"},
              "spec": {"template": {"spec": {"domain": {"cpu": {"sockets": "oops"}}}}}}
    snap = Snapshot(source="test")
    snap.add("VirtualMachine", [good, broken])
    vms, cluster = build_model(snap, DEFAULTS)
    assert [v.name for v in vms] == ["ok"]
    errs = [e for e in cluster.errors if e["code"] == "vm_parse_failed"]
    assert len(errs) == 1
    assert errs[0]["kind"] == "VirtualMachine" and errs[0]["target"] == "ns/broken"
    assert "ns/broken" in errs[0]["message"]


def test_config_override(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("dc_name_patterns: ['^ad-']\n")
    cfg = load_config(str(f))
    assert cfg["dc_name_patterns"] == ["^ad-"]
    assert cfg["dc_min_vcpu"] == DEFAULTS["dc_min_vcpu"]


def test_config_rejects_non_mapping_yaml(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("- just\n- a\n- list\n")
    with pytest.raises(ValueError):
        load_config(str(f))


def test_config_warns_on_unknown_keys(tmp_path, capsys):
    f = tmp_path / "c.yaml"
    f.write_text("dc_min_vcpu: 8\ntypo_key: 1\n")
    with pytest.warns(UserWarning, match="typo_key"):
        cfg = load_config(str(f))
    assert cfg["dc_min_vcpu"] == 8
    assert capsys.readouterr().err == ""


def test_unknown_os_vm_without_label_is_a_dc_candidate_not_a_dc():
    vm = {"metadata": {"namespace": "ns", "name": "corp-dc01"}, "spec": {"template": {"spec": {}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    r = vms[0]
    assert r.os_family == "unknown"
    assert r.dc_candidate is True
    assert r.is_dc is False


def test_linux_labelled_vm_is_never_a_dc_candidate():
    vm = {"metadata": {"namespace": "ns", "name": "corp-dc01", "labels": {"harvesterhci.io/os": "linux"}},
          "spec": {"template": {"spec": {}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    r = vms[0]
    assert r.os_family == "linux"
    assert r.dc_candidate is False


def test_any_non_windows_os_label_means_linux():
    vm = {"metadata": {"namespace": "ns", "name": "app", "labels": {"harvesterhci.io/os": "custom-distro"}},
          "spec": {"template": {"spec": {}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    assert vms[0].os_family == "linux"


def test_guest_osinfo_id_is_used_as_os_family_fallback_when_vmi_has_none():
    vm = {"metadata": {"namespace": "ns", "name": "app"}, "spec": {"template": {"spec": {}}}}
    snap = _snap_with_vm(vm)
    snap.guest[("ns", "app")] = {"osinfo": {"os": {"id": "sles", "prettyName": "SUSE Linux Enterprise Server 15 SP7"}}}
    vms, _ = build_model(snap, DEFAULTS)
    r = vms[0]
    assert r.os_family == "linux"
    assert r.os_name == "SUSE Linux Enterprise Server 15 SP7"


def test_guest_osinfo_mswindows_id_fallback_means_windows():
    vm = {"metadata": {"namespace": "ns", "name": "app"}, "spec": {"template": {"spec": {}}}}
    snap = _snap_with_vm(vm)
    snap.guest[("ns", "app")] = {"osinfo": {"os": {"id": "mswindows"}}}
    vms, _ = build_model(snap, DEFAULTS)
    assert vms[0].os_family == "windows"


def test_new_vm_fields_are_normalised():
    vm = {"metadata": {"namespace": "ns", "name": "w", "labels": {"harvesterhci.io/os": "windows"},
                       "annotations": {"harvesterhci.io/reservedMemory": "512Mi"}},
          "spec": {"template": {"spec": {
              "terminationGracePeriodSeconds": 3600,
              "domain": {
                  "cpu": {"cores": 2, "features": [{"name": "vmx", "policy": "disable"}, {"name": "invtsc"}]},
                  "memory": {"guest": "16Gi"},
                  "resources": {"limits": {"memory": "17Gi"}},
                  "devices": {"panicDevices": [{"model": "hyperv"}],
                              "disks": [{"name": "d", "disk": {"bus": "virtio"}, "cache": "writeback",
                                         "errorPolicy": "report"}]}}}}}}
    vmi = {"metadata": {"namespace": "ns", "name": "w"},
           "status": {"guestOSInfo": {"id": "mswindows", "prettyName": "Windows Server 2025 Standard",
                                      "versionId": "2022", "kernelRelease": "26100"}}}
    vms, _ = build_model(_snap_with_vm(vm, vmi), DEFAULTS)
    r = vms[0]
    assert r.os_version_id == "2022" and r.os_kernel_release == "26100"
    assert r.cpu_features == [{"name": "vmx", "policy": "disable"}, {"name": "invtsc", "policy": "require"}]
    assert r.termination_grace_seconds == 3600
    assert r.reserved_memory_gib == 1  # limit minus guest: what the Harvester mutator applied
    assert r.panic_devices == ["hyperv"]
    assert r.disks[0]["cache"] == "writeback" and r.disks[0]["error_policy"] == "report"


def test_reserved_memory_falls_back_to_the_annotation_then_unknown():
    def rec(meta_extra, domain):
        vm = {"metadata": dict({"namespace": "ns", "name": "w"}, **meta_extra),
              "spec": {"template": {"spec": {"domain": domain}}}}
        return build_model(_snap_with_vm(vm), DEFAULTS)[0][0]
    ann = {"annotations": {"harvesterhci.io/reservedMemory": "256Mi"}}
    assert rec(ann, {"resources": {"limits": {"memory": "8Gi"}}}).reserved_memory_gib == 0.25
    assert rec({}, {"resources": {"limits": {"memory": "8Gi"}}}).reserved_memory_gib is None
    assert rec({}, {}).reserved_memory_gib is None


def test_guest_osinfo_fills_the_version_fields():
    vm = {"metadata": {"namespace": "ns", "name": "app"}, "spec": {"template": {"spec": {}}}}
    snap = _snap_with_vm(vm)
    snap.guest[("ns", "app")] = {"osinfo": {"os": {"id": "mswindows", "versionId": "11", "kernelRelease": "22631"}}}
    r = build_model(snap, DEFAULTS)[0][0]
    assert r.os_version_id == "11" and r.os_kernel_release == "22631"


def test_clock_timezone_is_read_from_the_domain_clock():
    vm = {"metadata": {"namespace": "ns", "name": "w"},
          "spec": {"template": {"spec": {"domain": {"clock": {"timezone": "Europe/Berlin"}}}}}}
    r = build_model(_snap_with_vm(vm), DEFAULTS)[0][0]
    assert r.clock_timezone == "Europe/Berlin"


def test_clock_timezone_absent_by_default():
    vm = {"metadata": {"namespace": "ns", "name": "w"}, "spec": {"template": {"spec": {}}}}
    r = build_model(_snap_with_vm(vm), DEFAULTS)[0][0]
    assert r.clock_timezone == ""


def test_guest_timezone_is_read_from_the_live_guestosinfo_subresource_only():
    vm = {"metadata": {"namespace": "ns", "name": "app"}, "spec": {"template": {"spec": {}}}}
    snap = _snap_with_vm(vm)
    snap.guest[("ns", "app")] = {"osinfo": {"timezone": {"zone": "W. Europe Standard Time", "offset": 3600}}}
    r = build_model(snap, DEFAULTS)[0][0]
    assert r.guest_timezone_offset_seconds == 3600
    assert r.guest_timezone_zone == "W. Europe Standard Time"


def test_guest_timezone_string_as_returned_by_kubevirt():
    # real guestosinfo reply (KubeVirt 1.8, Windows guest): "timezone" is a "<zone>, <offset>" string
    vm = {"metadata": {"namespace": "ns", "name": "app"}, "spec": {"template": {"spec": {}}}}
    snap = _snap_with_vm(vm)
    snap.guest[("ns", "app")] = {"osinfo": {"timezone": "Romance Standard Time, 3600"}}
    r = build_model(snap, DEFAULTS)[0][0]
    assert r.guest_timezone_offset_seconds == 3600
    assert r.guest_timezone_zone == "Romance Standard Time"


def test_guest_timezone_malformed_string_stays_unknown():
    vm = {"metadata": {"namespace": "ns", "name": "app"}, "spec": {"template": {"spec": {}}}}
    snap = _snap_with_vm(vm)
    snap.guest[("ns", "app")] = {"osinfo": {"timezone": "UTC"}}
    r = build_model(snap, DEFAULTS)[0][0]
    assert r.guest_timezone_offset_seconds is None
    assert r.guest_timezone_zone == "UTC"


def test_guest_timezone_unknown_without_live_guest_data():
    # a bundle (or a VM whose guest agent never answered) never fills snap.guest: the field stays unknown
    vm = {"metadata": {"namespace": "ns", "name": "app"}, "spec": {"template": {"spec": {}}}}
    r = build_model(_snap_with_vm(vm), DEFAULTS)[0][0]
    assert r.guest_timezone_offset_seconds is None
    assert r.guest_timezone_zone == ""


def test_launcher_image_is_read_from_the_vmi_status():
    # the VMI is read in full, live and from a bundle: no new collection needed for this field
    vm = {"metadata": {"namespace": "ns", "name": "w"}, "spec": {"template": {"spec": {}}}}
    vmi = {"metadata": {"namespace": "ns", "name": "w"},
           "status": {"phase": "Running",
                     "launcherContainerImageVersion": "registry.suse.com/suse/sles/16.0/virt-launcher:1.8.4-11.23"}}
    r = build_model(_snap_with_vm(vm, vmi), DEFAULTS)[0][0]
    assert r.launcher_image == "registry.suse.com/suse/sles/16.0/virt-launcher:1.8.4-11.23"


def test_launcher_image_unknown_when_not_running_or_not_reported():
    vm = {"metadata": {"namespace": "ns", "name": "w"}, "spec": {"template": {"spec": {}}}}
    r = build_model(_snap_with_vm(vm), DEFAULTS)[0][0]
    assert r.launcher_image == ""
    vmi = {"metadata": {"namespace": "ns", "name": "w"}, "status": {"phase": "Running"}}
    r = build_model(_snap_with_vm(vm, vmi), DEFAULTS)[0][0]
    assert r.launcher_image == ""


def test_new_cluster_facts():
    snap = Snapshot(source="test")
    _, c = build_model(snap, DEFAULTS)
    assert c.default_cpu_model is None and c.default_grace_seconds is None and c.migration_network is None
    snap.add("KubeVirt", [{"metadata": {"name": "kubevirt"}, "spec": {"configuration": {"cpuModel": "Skylake-Server"}}}])
    snap.add("Setting", [{"metadata": {"name": "default-vm-termination-grace-period-seconds"}, "default": "120"}])
    _, c = build_model(snap, DEFAULTS)
    assert c.default_cpu_model == "Skylake-Server"
    assert c.default_grace_seconds == 120
    assert c.migration_network == ""  # settings read, vm-migration-network absent
    snap.objects["KubeVirt"] = [{"metadata": {"name": "kubevirt"}, "spec": {}}]
    snap.objects["Setting"].append({"metadata": {"name": "vm-migration-network"}, "value": '{"vlan": 100}'})
    _, c = build_model(snap, DEFAULTS)
    assert c.default_cpu_model == "" and c.migration_network == '{"vlan": 100}'


def test_additional_guest_memory_overhead_ratio():
    snap = Snapshot(source="test")
    _, c = build_model(snap, DEFAULTS)
    assert c.additional_guest_memory_overhead_ratio is None  # setting absent
    assert c.settings_read is False  # "Setting" kind was never collected
    snap.add("Setting", [{"metadata": {"name": "additional-guest-memory-overhead-ratio"}, "value": "1.5"}])
    _, c = build_model(snap, DEFAULTS)
    assert c.additional_guest_memory_overhead_ratio == 1.5
    assert c.settings_read is True
    snap.objects["Setting"] = [{"metadata": {"name": "additional-guest-memory-overhead-ratio"}, "value": "0"}]
    _, c = build_model(snap, DEFAULTS)
    assert c.additional_guest_memory_overhead_ratio == 0.0
    # unreadable value: kept at None instead of crashing, so the per-VM logic still applies
    snap.objects["Setting"] = [{"metadata": {"name": "additional-guest-memory-overhead-ratio"}, "value": "not-a-number"}]
    _, c = build_model(snap, DEFAULTS)
    assert c.additional_guest_memory_overhead_ratio is None


def _windows_16gib_vm(reserved_annotation_mib):
    return {"metadata": {"namespace": "ns", "name": "w", "labels": {"harvesterhci.io/os": "windows"},
                        "annotations": {"harvesterhci.io/reservedMemory": "%dMi" % reserved_annotation_mib}},
            "spec": {"template": {"spec": {"domain": {
                "memory": {"guest": "16Gi"},
                "resources": {"limits": {"memory": "%dMi" % (16384 + reserved_annotation_mib)}}}}}}}


def test_win_reserved_memory_na_when_settings_kind_was_never_collected():
    from harvester_reports.rules.fleet_rules import FLEET_BY_ID

    snap = Snapshot(source="test")
    snap.add("VirtualMachine", [_windows_16gib_vm(0)])
    vms, cluster = build_model(snap, DEFAULTS)
    findings, counts = FLEET_BY_ID["WIN-RESERVED-MEMORY"].check_fleet(vms, cluster, DEFAULTS)
    assert findings == [] and counts == {"pass": 0, "finding": 0, "na": 1}


def test_win_reserved_memory_finding_when_the_ratio_setting_is_explicitly_zero():
    from harvester_reports.rules.fleet_rules import FLEET_BY_ID

    snap = Snapshot(source="test")
    snap.add("VirtualMachine", [_windows_16gib_vm(0)])
    snap.add("Setting", [{"metadata": {"name": "additional-guest-memory-overhead-ratio"}, "value": "0"}])
    vms, cluster = build_model(snap, DEFAULTS)
    findings, counts = FLEET_BY_ID["WIN-RESERVED-MEMORY"].check_fleet(vms, cluster, DEFAULTS)
    assert counts == {"pass": 0, "finding": 1, "na": 0}
    assert findings[0].target == "ns/w" and "0 MiB reserved" in findings[0].detail


def test_settings_read_true_even_when_the_setting_list_is_empty():
    # the "Setting" kind was collected (an empty list is still a collected kind), just with no
    # object for this particular setting: distinct from the kind never having been read at all.
    snap = Snapshot(source="test")
    snap.add("Setting", [])
    _, c = build_model(snap, DEFAULTS)
    assert c.settings_read is True
    assert c.additional_guest_memory_overhead_ratio is None


def test_vmi_termination_grace_seconds_reflects_the_running_value():
    vm = {"metadata": {"namespace": "ns", "name": "w"},
          "spec": {"template": {"spec": {"terminationGracePeriodSeconds": 120}}}}
    vmi = {"metadata": {"namespace": "ns", "name": "w"}, "spec": {"terminationGracePeriodSeconds": 3600}}
    vms, _ = build_model(_snap_with_vm(vm, vmi), DEFAULTS)
    r = vms[0]
    assert r.termination_grace_seconds == 120  # VM spec: what would apply on the next create/update
    assert r.vmi_termination_grace_seconds == 3600  # VMI spec: the value actually in effect


def test_vmi_termination_grace_seconds_absent_without_a_vmi():
    vm = {"metadata": {"namespace": "ns", "name": "w"},
          "spec": {"template": {"spec": {"terminationGracePeriodSeconds": 120}}}}
    vms, _ = build_model(_snap_with_vm(vm), DEFAULTS)
    assert vms[0].vmi_termination_grace_seconds is None
