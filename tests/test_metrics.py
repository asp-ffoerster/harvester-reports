from harvester_reports.config import DEFAULTS
from harvester_reports.metrics import METRICS_BY_ID, collect_metrics
from harvester_reports.model import VMRecord


def fake_fetch(responses):
    def fetch(url, params):
        for key, value in responses.items():
            if key in params["query"]:
                return {"status": "success", "data": {"result": value}}
        return {"status": "success", "data": {"result": []}}
    return fetch


def test_collect_and_rules():
    vm = VMRecord(namespace="ns", name="vm1", running=True)
    other = VMRecord(namespace="ns", name="vm2", running=True)
    responses = {
        "container_cpu_cfs_throttled_periods_total": [
            {"metric": {"namespace": "ns", "pod": "virt-launcher-vm1-abcde"}, "value": [0, "0.2"]}],
        "kubevirt_vmi_vcpu_delay_seconds_total": [
            {"metric": {"namespace": "ns", "name": "vm1"}, "value": [0, "0.01"]}],
    }
    errors = collect_metrics([vm, other], "http://prom", None, "24h", fetch=fake_fetch(responses))
    assert errors == []
    assert vm.metrics["cpu_throttle_ratio"] == 0.2
    assert METRICS_BY_ID["MET-CPU-THROTTLE"].check(vm, DEFAULTS).status == "finding"
    assert METRICS_BY_ID["MET-VCPU-DELAY"].check(vm, DEFAULTS).status == "pass"
    assert METRICS_BY_ID["MET-CPU-THROTTLE"].check(other, DEFAULTS).status == "na"


def test_nan_or_inf_metric_is_not_evaluable():
    nan_vm = VMRecord(namespace="ns", name="vm1", running=True, metrics={"cpu_throttle_ratio": float("nan")})
    inf_vm = VMRecord(namespace="ns", name="vm2", running=True, metrics={"cpu_throttle_ratio": float("inf")})
    assert METRICS_BY_ID["MET-CPU-THROTTLE"].check(nan_vm, DEFAULTS).status == "na"
    assert METRICS_BY_ID["MET-CPU-THROTTLE"].check(inf_vm, DEFAULTS).status == "na"
