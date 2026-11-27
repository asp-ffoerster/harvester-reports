import json
import subprocess

from harvester_reports.sources.live import KUBECTL_NOT_FOUND, KubectlError, load_live, make_runner, RESOURCES


def fake_runner_factory(responses, calls):
    def runner(args):
        calls.append(args)
        key = " ".join(args)
        for prefix, value in responses.items():
            if key.startswith(prefix):
                if isinstance(value, Exception):
                    raise value
                return json.dumps(value)
        raise KubectlError("NotFound: " + key)
    return runner


def test_live_reads_resources_and_guest_info():
    vm = {"metadata": {"name": "vm1", "namespace": "ns1"}}
    vmi = {"metadata": {"name": "vm1", "namespace": "ns1"},
           "status": {"conditions": [{"type": "AgentConnected", "status": "True"}]}}
    responses = {
        "get virtualmachines.kubevirt.io": {"items": [vm]},
        "get virtualmachineinstances.kubevirt.io": {"items": [vmi]},
        "get --raw /apis/subresources.kubevirt.io/v1/namespaces/ns1/virtualmachineinstances/vm1/guestosinfo":
            {"os": {"id": "mswindows"}},
    }
    calls = []
    snap = load_live(runner=fake_runner_factory(responses, calls))
    assert snap.source == "live"
    assert snap.objects["VirtualMachine"] == [vm]
    assert snap.guest[("ns1", "vm1")]["osinfo"] == {"os": {"id": "mswindows"}}
    # every call is read-only
    assert all(c[0] == "get" for c in calls)
    # secrets and configmaps are never requested
    assert not any("secret" in " ".join(c).lower() or "configmap" in " ".join(c).lower() for c in calls)


def test_live_records_errors_and_continues():
    calls = []
    responses = {"get virtualmachines.kubevirt.io": KubectlError("Forbidden")}
    snap = load_live(guest=False, runner=fake_runner_factory(responses, calls))
    assert any("VirtualMachine" in e and "Forbidden" in e for e in snap.errors)
    assert len(calls) == len(RESOURCES)


def test_runner_raises_clean_error_when_kubectl_is_not_installed(monkeypatch):
    def fake_run(*args, **kwargs):
        raise FileNotFoundError("[Errno 2] No such file or directory: 'kubectl'")

    monkeypatch.setattr(subprocess, "run", fake_run)
    run = make_runner(None, None)
    try:
        run(["get", "pods"])
        assert False, "expected KubectlError"
    except KubectlError as exc:
        assert str(exc) == KUBECTL_NOT_FOUND
