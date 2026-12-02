"""Live guest driver collection (guest-get-devices through the virt-launcher pod), kubectl mocked."""
import json
import os
import subprocess
import threading
import time

import pytest

from harvester_reports import audit
from harvester_reports.cli import main
from harvester_reports.sources.live import GUEST_GET_DEVICES, KubectlError, load_live, make_runner

SAMPLE = os.path.join(os.path.dirname(__file__), "fixtures", "guest-get-devices-ws2025.json")
FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")
FORBIDDEN = ('Error from server (Forbidden): pods "virt-launcher-x" is forbidden: User "system:serviceaccount:'
             'default:harvester-reports" cannot create resource "pods/exec" in API group "" in the namespace "ns"')


def _reply():
    with open(SAMPLE, encoding="utf-8") as fh:
        return fh.read()


def _vmi(name, ns="ns", uid=None, agent=True, phase="Running", node="n1", os_id="mswindows"):
    status = {"phase": phase, "nodeName": node,
              "conditions": [{"type": "AgentConnected", "status": "True" if agent else "False"}]}
    if os_id:
        status["guestOSInfo"] = {"id": os_id}
    return {"metadata": {"name": name, "namespace": ns, "uid": uid or "uid-" + name}, "status": status}


def _pod(vm, ns="ns", uid=None, node="n1", suffix="abcde"):
    return {"metadata": {"name": "virt-launcher-%s-%s" % (vm, suffix), "namespace": ns,
                         "labels": {"kubevirt.io/created-by": uid or "uid-" + vm, "vm.kubevirt.io/name": vm}},
            "spec": {"nodeName": node}, "status": {"phase": "Running"}}


def _agent_cmd(ns, pod, domain):
    return ["exec", "-n", ns, pod, "-c", "compute", "--", "virsh", "qemu-agent-command", domain, GUEST_GET_DEVICES]


class FakeKubectl:
    """get: JSON lists by resource; exec: a function of the argument list (str or exception)."""

    def __init__(self, vmis, pods, on_exec):
        self.vmis, self.pods, self.on_exec = vmis, pods, on_exec
        self.calls, self.lock = [], threading.Lock()

    def __call__(self, args):
        with self.lock:
            self.calls.append(list(args))
        if args[0] == "exec":
            out = self.on_exec(args)
            if isinstance(out, Exception):
                raise out
            return out
        resource = args[1] if args[1] != "-l" else args[3]
        if resource.startswith("virtualmachines."):
            return json.dumps({"items": [{"metadata": {"name": v["metadata"]["name"], "namespace": v["metadata"]["namespace"]}}
                                         for v in self.vmis]})
        if resource.startswith("virtualmachineinstances."):
            return json.dumps({"items": self.vmis})
        if resource == "pods":
            return json.dumps({"items": self.pods})
        return json.dumps({"items": []})

    def execs(self):
        return [c for c in self.calls if c[0] == "exec"]


def _load(fake, **kw):
    return load_live(guest=False, runner=fake, collect_drivers=True, **kw)


def test_collects_drivers_with_one_agent_command_in_the_launcher_pod():
    fake = FakeKubectl([_vmi("win1")], [_pod("win1")], lambda args: _reply())
    snap = _load(fake)
    assert fake.execs() == [_agent_cmd("ns", "virt-launcher-win1-abcde", "ns_win1")]
    drivers = snap.drivers[("ns", "win1")]
    assert [d["name"] for d in drivers][-1] == "SUSE Block Driver for Windows"
    assert all(d["source"] == "agent" for d in drivers)
    assert snap.drivers_collection is True and snap.errors == []


def test_vms_that_cannot_answer_are_skipped_with_a_reason():
    vmis = [_vmi("stopped", phase="Scheduling"), _vmi("noagent", agent=False), _vmi("linux", os_id="centos"),
            _vmi("nopod"), _vmi("win")]
    fake = FakeKubectl(vmis, [_pod("stopped"), _pod("noagent"), _pod("linux"), _pod("win")], lambda args: _reply())
    snap = _load(fake)
    assert [c[3] for c in fake.execs()] == ["virt-launcher-win-abcde"]
    assert snap.drivers_reason == {
        ("ns", "stopped"): "VM not running", ("ns", "noagent"): "guest agent not connected",
        ("ns", "linux"): "not a Windows guest (guest-get-devices is Windows only)",
        ("ns", "nopod"): "virt-launcher pod not found"}
    assert list(snap.drivers) == [("ns", "win")]


def test_unknown_guest_os_is_still_queried():
    fake = FakeKubectl([_vmi("win", os_id=None)], [_pod("win")], lambda args: _reply())
    assert ("ns", "win") in _load(fake).drivers


def test_forbidden_on_the_first_exec_stops_every_other_attempt():
    vmis = [_vmi("a"), _vmi("b"), _vmi("c")]
    fake = FakeKubectl(vmis, [_pod("a"), _pod("b"), _pod("c")], lambda args: KubectlError(FORBIDDEN))
    snap = _load(fake)
    assert len(fake.execs()) == 1
    assert [e["code"] for e in snap.errors] == ["exec_forbidden"]
    assert "pods/exec" in snap.errors[0]["message"]
    assert set(snap.drivers_reason.values()) == {"exec forbidden (pods/exec not granted)"}
    assert snap.drivers == {}


def test_domain_name_falls_back_to_the_single_libvirt_domain():
    def on_exec(args):
        if args[-2:] == ["list", "--name"]:
            return "renamed_domain\n\n"
        if args[-2] == "ns_win":
            return KubectlError("error: failed to get domain 'ns_win'")
        return _reply()
    fake = FakeKubectl([_vmi("win")], [_pod("win")], on_exec)
    snap = _load(fake)
    assert [c[8:] for c in fake.execs()] == [["qemu-agent-command", "ns_win", GUEST_GET_DEVICES], ["list", "--name"],
                                             ["qemu-agent-command", "renamed_domain", GUEST_GET_DEVICES]]
    assert ("ns", "win") in snap.drivers


def test_domain_fallback_needs_exactly_one_domain():
    def on_exec(args):
        if args[-2:] == ["list", "--name"]:
            return "one\ntwo\n"
        return KubectlError("error: failed to get domain 'ns_win'")
    snap = _load(FakeKubectl([_vmi("win")], [_pod("win")], on_exec))
    assert [e["code"] for e in snap.errors] == ["guest_drivers_failed"]
    assert snap.drivers_reason[("ns", "win")] == "guest agent command failed"


def test_per_vm_failures_are_partial_errors_and_the_others_are_collected():
    def on_exec(args):
        pod = args[3]
        if "unsupported" in pod:
            return KubectlError("error: internal error: unable to execute QEMU agent command 'guest-get-devices': "
                                "The command guest-get-devices has not been found\ncommand terminated with exit code 1")
        if "slow" in pod:
            return KubectlError("kubectl timed out after 60s", code="read_timeout")
        if "garbage" in pod:
            return "not json"
        return _reply()
    names = ("unsupported", "slow", "garbage", "good")
    snap = _load(FakeKubectl([_vmi(n) for n in names], [_pod(n) for n in names], on_exec))
    by_target = {e["target"]: e for e in snap.errors}
    assert by_target["ns/unsupported"]["code"] == "guest_drivers_failed"
    assert by_target["ns/slow"]["code"] == "read_timeout"
    assert by_target["ns/garbage"]["code"] == "guest_drivers_failed"
    assert all(e["kind"] == "VirtualMachineInstance" for e in snap.errors)
    # the message is short: the last line of the error only
    assert by_target["ns/unsupported"]["message"] == "guest drivers ns/unsupported: command terminated with exit code 1"
    assert snap.drivers_reason == {("ns", "unsupported"): "guest agent command failed",
                                   ("ns", "slow"): "guest agent command timed out",
                                   ("ns", "garbage"): "invalid guest agent reply"}
    assert list(snap.drivers) == [("ns", "good")]


def test_the_pod_on_the_vmi_node_is_used_during_a_migration():
    pods = [_pod("win", node="n2", suffix="target"), _pod("win", node="n1", suffix="source")]
    fake = FakeKubectl([_vmi("win", node="n1")], pods, lambda args: _reply())
    _load(fake)
    assert [c[3] for c in fake.execs()] == ["virt-launcher-win-source"]


def test_parallelism_is_bounded():
    state = {"now": 0, "max": 0}
    lock = threading.Lock()

    def on_exec(args):
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        time.sleep(0.01)
        with lock:
            state["now"] -= 1
        return _reply()
    names = ["vm%02d" % i for i in range(24)]
    snap = _load(FakeKubectl([_vmi(n) for n in names], [_pod(n) for n in names], on_exec), workers=4)
    assert len(snap.drivers) == 24
    assert 1 < state["max"] <= 4


def test_without_the_option_nothing_is_executed():
    fake = FakeKubectl([_vmi("win")], [_pod("win")], lambda args: _reply())
    snap = load_live(guest=False, runner=fake)
    assert fake.execs() == [] and snap.drivers_collection is False


# ---- the real runner ----------------------------------------------------------------------------
def test_get_runner_refuses_exec(tmp_path):
    run = make_runner("kc", None, str(tmp_path))
    with pytest.raises(KubectlError, match="refusing"):
        run(_agent_cmd("ns", "pod", "ns_vm"))


@pytest.mark.parametrize("args", [
    ["get", "pods"],
    ["exec", "-n", "ns", "pod", "-c", "compute", "--", "sh", "-c", "id"],
    ["exec", "-n", "ns", "pod", "-c", "compute", "--", "virsh", "qemu-agent-command", "d",
     '{"execute":"guest-exec","arguments":{"path":"cmd.exe"}}'],
    ["exec", "-n", "ns", "pod", "-c", "hook-sidecar-0", "--", "virsh", "list", "--name"],
    ["exec", "-n", "ns", "pod", "-c", "compute", "--", "virsh", "list", "--all"],
    ["exec", "-it", "ns", "pod", "-c", "compute", "--", "virsh", "list", "--name"],
])
def test_exec_runner_allows_only_the_two_read_only_virsh_commands(tmp_path, monkeypatch, args):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("must not reach kubectl"))
    run = make_runner("kc", None, str(tmp_path), verbs=("exec",))
    with pytest.raises(KubectlError, match="refusing"):
        run(args)


def test_live_collection_command_line_and_environment(monkeypatch, tmp_path):
    kubeconfig = tmp_path / "kc"
    kubeconfig.write_text("apiVersion: v1\n")
    monkeypatch.setenv("KUBECONFIG", "/elsewhere/config")
    fake = FakeKubectl([_vmi("win")], [_pod("win")], lambda args: _reply())
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append((cmd, kwargs))
        i = cmd.index("--cache-dir") + 2
        try:
            out = fake(cmd[i:])
        except KubectlError as exc:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=str(exc))
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = audit(kubeconfig=str(kubeconfig), context="ctx", guest=False, timeout=7, collect_guest_drivers=True)
    vm = result.clusters[0].vms[0]
    assert vm.drivers and vm.drivers_reason == ""
    execs = [(cmd, kw) for cmd, kw in seen if "exec" in cmd]
    assert len(execs) == 1
    cmd, kwargs = execs[0]
    assert cmd[:3] == ["kubectl", "--kubeconfig", str(kubeconfig)] and cmd[cmd.index("--context") + 1] == "ctx"
    assert cmd[-1] == GUEST_GET_DEVICES and "shell" not in kwargs
    assert set(kwargs["env"]) == {"PATH", "HOME"} and kwargs["timeout"] == 7
    assert len({c[c.index("--cache-dir") + 1] for c, _ in seen}) == 1


def test_cli_option_with_a_bundle_is_a_clear_error(tmp_path, capsys):
    assert main(["audit", "--bundle", FIXTURE, "--collect-guest-drivers", "--out", str(tmp_path / "o")]) == 1
    assert "live cluster" in capsys.readouterr().err


def test_cli_passes_the_option_to_audit(monkeypatch, tmp_path):
    import harvester_reports.cli as cli
    seen = {}

    def fake_audit(**kw):
        seen.update(kw)
        return audit(bundle=FIXTURE)
    monkeypatch.setattr(cli, "audit", fake_audit)
    assert main(["audit", "--kubeconfig", "kc", "--collect-guest-drivers", "--out", str(tmp_path / "o")]) == 0
    assert seen["collect_guest_drivers"] is True
