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


def test_failed_query_is_a_structured_error():
    def fetch(url, params):
        raise OSError("connection refused")
    errors = collect_metrics([VMRecord(namespace="ns", name="vm1")], "http://prom", None, "24h", fetch=fetch)
    assert len(errors) == 3
    assert {e["code"] for e in errors} == {"metrics_failed"}
    assert "connection refused" in errors[0]["message"]


def test_timed_out_query_is_a_metrics_timeout_error():
    import socket
    import urllib.error

    calls = []

    def fetch(url, params):
        calls.append(1)
        if len(calls) == 1:
            raise socket.timeout("timed out")
        raise urllib.error.URLError(socket.timeout("timed out"))
    errors = collect_metrics([], "http://prom", None, "24h", fetch=fetch)
    assert [e["code"] for e in errors] == ["metrics_timeout"] * 3


def test_timeout_is_passed_to_the_http_call(monkeypatch):
    import harvester_reports.metrics as metrics

    seen = []

    def fake_http_fetch(url, params, token=None, timeout=60):
        seen.append(timeout)
        return {"data": {"result": []}}
    monkeypatch.setattr(metrics, "http_fetch", fake_http_fetch)
    assert collect_metrics([], "http://prom", "t", "24h", timeout=7) == []
    assert seen == [7, 7, 7]


def test_missing_metric_value_is_not_evaluable():
    vm = VMRecord(namespace="ns", name="vm1", running=True, metrics={"cpu_throttle_ratio": None})
    assert METRICS_BY_ID["MET-CPU-THROTTLE"].check(vm, DEFAULTS).status == "na"
