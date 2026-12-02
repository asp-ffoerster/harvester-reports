import pytest

from harvester_reports.config import DEFAULTS
from harvester_reports.model import ClusterFacts, VMRecord
from harvester_reports.rules.base import run_rules
from harvester_reports.rules.vm_rules import RULES_BY_ID

FULL_HYPERV = {"relaxed", "vapic", "spinlocks", "vpindex", "synic", "synictimer", "ipi", "runtime", "reset"}
GOOD_TIMERS = {"hpet": {"present": False}, "hyperv": {}, "pit": {"tickPolicy": "delay"}, "rtc": {"tickPolicy": "catchup"}}


def win(**kw):
    base = dict(namespace="ns", name="app01", os_family="windows", running=True, vcpu=4, memory_gib=16,
                hyperv=set(FULL_HYPERV), timers=dict(GOOD_TIMERS), agent_connected=True,
                nics=[{"name": "nic0", "model": "virtio", "network": "ns/n", "mac": ""}],
                disks=[{"name": "root", "kind": "disk", "bus": "virtio"}], multiqueue=True,
                cpu_limit=None)
    base.update(kw)
    return VMRecord(**base)


def check(rule_id, vm):
    return RULES_BY_ID[rule_id].check(vm, DEFAULTS).status


def test_emulated_nic_and_disk():
    assert check("HW-EMULATED-NIC", win()) == "pass"
    assert check("HW-EMULATED-NIC", win(nics=[{"name": "n", "model": "e1000", "network": "", "mac": ""}])) == "finding"
    cd_only = win(disks=[{"name": "root", "kind": "disk", "bus": "virtio"}, {"name": "cd", "kind": "cdrom", "bus": "sata"}])
    assert check("HW-EMULATED-DISK", cd_only) == "pass"
    assert check("HW-EMULATED-DISK", win(disks=[{"name": "root", "kind": "disk", "bus": "sata"}])) == "finding"


def test_windows_tuning_rules_scope():
    assert check("WIN-HYPERV", win()) == "pass"
    assert check("WIN-HYPERV", win(hyperv={"relaxed"})) == "finding"
    assert check("WIN-HYPERV", win(os_family="linux", hyperv=set())) == "pass"
    assert check("WIN-TIMERS", win(timers={})) == "finding"


def test_multiqueue_and_cpu_limit():
    assert check("NET-SINGLE-QUEUE", win(multiqueue=False)) == "finding"
    assert check("NET-SINGLE-QUEUE", win(vcpu=2, multiqueue=False)) == "pass"
    assert check("CPU-LIMIT-EQ-VCPU", win(cpu_limit=4.0)) == "finding"
    assert check("CPU-LIMIT-EQ-VCPU", win(cpu_limit=None)) == "na"


def test_dc_sizing_and_agent():
    assert check("DC-SIZING", win(is_dc=True, vcpu=2, memory_gib=4)) == "finding"
    assert check("DC-SIZING", win(is_dc=False, vcpu=2)) == "pass"
    assert check("AGENT-MISSING", win(agent_connected=False)) == "finding"
    assert check("AGENT-MISSING", win(running=False, agent_connected=None)) == "na"


def test_unknown_os_gives_na_on_win_and_dc_rules():
    unknown_dc = win(os_family="unknown", dc_candidate=True, is_dc=False)
    assert check("WIN-HYPERV", unknown_dc) == "na"
    assert check("WIN-TIMERS", unknown_dc) == "na"
    assert check("DC-SIZING", unknown_dc) == "na"


def test_win_rules_pass_for_linux():
    linux = win(os_family="linux", hyperv=set(), timers={})
    assert check("WIN-HYPERV", linux) == "pass"
    assert check("WIN-TIMERS", linux) == "pass"


def test_dc_sizing_pass_when_not_a_dc_candidate():
    assert check("DC-SIZING", win(os_family="unknown", dc_candidate=False, is_dc=False)) == "pass"


def test_large_vm_placement():
    assert check("LARGE-VM-PLACEMENT", win(vcpu=16, dedicated_cpu=False)) == "finding"
    assert check("LARGE-VM-PLACEMENT", win(vcpu=16, dedicated_cpu=True)) == "pass"


@pytest.mark.parametrize("rule_id, kwargs", [
    ("DC-SIZING", dict(is_dc=True)),
    ("LARGE-VM-PLACEMENT", dict(vcpu=32)),
])
def test_na_when_memory_is_unknown(rule_id, kwargs):
    assert check(rule_id, win(memory_gib=0.0, **kwargs)) == "na"


def test_run_rules_counts():
    findings, counts = run_rules([win(), win(name="b", multiqueue=False)], ClusterFacts(), DEFAULTS)
    assert counts["NET-SINGLE-QUEUE"] == {"pass": 1, "finding": 1, "na": 0}
    assert [f.target for f in findings if f.rule_id == "NET-SINGLE-QUEUE"] == ["ns/b"]


def test_migration_single_stream():
    assert check("MIGRATION-SINGLE-STREAM", win(cpu_limit=8.0, memory_gib=32)) == "finding"
    assert check("MIGRATION-SINGLE-STREAM", win(cpu_limit=8.0, memory_gib=16)) == "pass"
    assert check("MIGRATION-SINGLE-STREAM", win(cpu_limit=None, memory_gib=64)) == "pass"
    assert check("MIGRATION-SINGLE-STREAM", win(cpu_limit=8.0, memory_gib=0.0)) == "na"
    cfg = dict(DEFAULTS, large_vm_migration_memory_gib=8)
    assert RULES_BY_ID["MIGRATION-SINGLE-STREAM"].check(win(cpu_limit=8.0, memory_gib=16), cfg).status == "finding"


def test_panic_device():
    assert check("PANIC-DEVICE", win(panic_devices=["hyperv"])) == "finding"
    assert check("PANIC-DEVICE", win(panic_devices=["isa"])) == "pass"
    assert check("PANIC-DEVICE", win()) == "pass"
    assert check("PANIC-DEVICE", win(os_family="linux", panic_devices=["hyperv"])) == "pass"
    assert check("PANIC-DEVICE", win(os_family="unknown", panic_devices=["hyperv"])) == "na"


def disk(**kw):
    d = {"name": "root", "kind": "disk", "bus": "virtio", "cache": "", "error_policy": ""}
    d.update(kw)
    return d


@pytest.mark.parametrize("kw, expected", [
    (dict(), "pass"),
    (dict(cache="none", error_policy="stop"), "pass"),
    (dict(cache="writethrough"), "pass"),
    (dict(cache="writeback"), "finding"),
    (dict(cache="unsafe"), "finding"),
    (dict(error_policy="ignore"), "finding"),
    (dict(error_policy="report"), "finding"),
    (dict(error_policy="enospace"), "finding"),
])
def test_disk_cache_policy(kw, expected):
    assert check("DISK-CACHE-POLICY", win(os_family="linux", disks=[disk(**kw)])) == expected


def test_disk_cache_policy_reads_disks_from_older_reports():
    assert check("DISK-CACHE-POLICY", win(disks=[{"name": "root", "kind": "disk", "bus": "virtio"}])) == "pass"


def test_win_clock_utc_timezone_set_passes_with_an_unknown_launcher_image():
    # launcher_image="" (VM not running, or the field was not reported): not assumed to lack tzdata
    assert check("WIN-CLOCK-UTC", win(clock_timezone="Europe/Berlin", launcher_image="")) == "pass"
    # a non-zero guest offset would otherwise be a finding: an explicit VM timezone still passes
    assert check("WIN-CLOCK-UTC", win(clock_timezone="Europe/Berlin", guest_timezone_offset_seconds=3600,
                                      launcher_image="")) == "pass"


def test_win_clock_utc_timezone_set_passes_with_a_launcher_image_known_to_have_tzdata():
    assert check("WIN-CLOCK-UTC", win(
        clock_timezone="Europe/Berlin",
        launcher_image="registry.suse.com/suse/sles/15.7/virt-launcher:1.7.4-150700.3.24.2")) == "pass"


def test_win_clock_utc_timezone_ignored_by_a_launcher_image_without_tzdata_is_a_finding():
    vm = win(clock_timezone="Europe/Berlin",
             launcher_image="registry.suse.com/suse/sles/16.0/virt-launcher:1.8.4-11.23")
    res = RULES_BY_ID["WIN-CLOCK-UTC"].check(vm, DEFAULTS)
    assert res.status == "finding"
    assert "ignored" in res.detail


def test_win_clock_utc_guest_offset_zero_passes():
    assert check("WIN-CLOCK-UTC", win(clock_timezone="", guest_timezone_offset_seconds=0)) == "pass"


def test_win_clock_utc_guest_offset_nonzero_is_a_finding():
    vm = win(clock_timezone="", guest_timezone_offset_seconds=3600, guest_timezone_zone="W. Europe Standard Time")
    res = RULES_BY_ID["WIN-CLOCK-UTC"].check(vm, DEFAULTS)
    assert res.status == "finding"
    assert "W. Europe Standard Time" in res.detail


def test_win_clock_utc_unknown_guest_timezone_is_a_finding():
    vm = win(clock_timezone="", guest_timezone_offset_seconds=None)
    res = RULES_BY_ID["WIN-CLOCK-UTC"].check(vm, DEFAULTS)
    assert res.status == "finding"
    assert res.detail == "guest time zone not reported; no finding if the guest uses UTC or sets RealTimeIsUniversal=1"


def test_win_clock_utc_scope():
    assert check("WIN-CLOCK-UTC", win(os_family="linux", clock_timezone="")) == "pass"
    assert check("WIN-CLOCK-UTC", win(os_family="unknown", clock_timezone="")) == "na"


def test_invtsc_windows():
    assert check("INVTSC-WINDOWS", win(cpu_features=[{"name": "invtsc", "policy": "require"}])) == "finding"
    assert check("INVTSC-WINDOWS", win(cpu_features=[{"name": "invtsc", "policy": "force"}])) == "finding"
    assert check("INVTSC-WINDOWS", win(cpu_features=[{"name": "invtsc", "policy": "disable"}])) == "pass"
    assert check("INVTSC-WINDOWS", win()) == "pass"
    assert check("INVTSC-WINDOWS", win(os_family="linux", cpu_features=[{"name": "invtsc", "policy": "require"}])) == "pass"
    assert check("INVTSC-WINDOWS", win(os_family="unknown", cpu_features=[{"name": "invtsc", "policy": "require"}])) == "na"
