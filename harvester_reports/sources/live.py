"""Read a live cluster through kubectl, read-only."""
import json
import subprocess
from typing import Callable, List, Optional

from harvester_reports.snapshot import Snapshot

# kind -> kubectl resource name
RESOURCES = {
    "VirtualMachine": "virtualmachines.kubevirt.io",
    "VirtualMachineInstance": "virtualmachineinstances.kubevirt.io",
    "KubeVirt": "kubevirts.kubevirt.io",
    "Node": "nodes",
    "NetworkAttachmentDefinition": "network-attachment-definitions.k8s.cni.cncf.io",
    "Setting": "settings.harvesterhci.io",
}
GUEST_PATH = "/apis/subresources.kubevirt.io/v1/namespaces/%s/virtualmachineinstances/%s/%s"


class KubectlError(Exception):
    pass


KUBECTL_NOT_FOUND = "kubectl not found in PATH: install kubectl or use --bundle"


def make_runner(kubeconfig: Optional[str], context: Optional[str]) -> Callable[[List[str]], str]:
    base = ["kubectl"]
    if kubeconfig:
        base += ["--kubeconfig", kubeconfig]
    if context:
        base += ["--context", context]

    def run(args: List[str]) -> str:
        if args[0] != "get":
            raise KubectlError("refusing non read-only verb: %s" % args[0])
        try:
            proc = subprocess.run(base + args, capture_output=True, text=True, timeout=300)
        except FileNotFoundError:
            raise KubectlError(KUBECTL_NOT_FOUND)
        if proc.returncode != 0:
            raise KubectlError(proc.stderr.strip() or "kubectl exit %d" % proc.returncode)
        return proc.stdout

    return run


def _agent_connected(vmi: dict) -> bool:
    for cond in (vmi.get("status") or {}).get("conditions") or []:
        if cond.get("type") == "AgentConnected" and cond.get("status") == "True":
            return True
    return False


def load_live(kubeconfig: Optional[str] = None, context: Optional[str] = None,
              guest: bool = True, runner: Optional[Callable[[List[str]], str]] = None) -> Snapshot:
    runner = runner or make_runner(kubeconfig, context)
    snap = Snapshot(source="live")
    for kind, resource in RESOURCES.items():
        try:
            doc = json.loads(runner(["get", resource, "-A", "-o", "json"]))
            snap.add(kind, doc.get("items") or [])
        except (KubectlError, ValueError) as exc:
            snap.errors.append("%s: %s" % (kind, exc))
    if not guest:
        return snap
    for vmi in snap.objects.get("VirtualMachineInstance", []):
        if not _agent_connected(vmi):
            continue
        ns, name = vmi["metadata"]["namespace"], vmi["metadata"]["name"]
        entry = {}
        for sub, key in (("guestosinfo", "osinfo"),):
            try:
                entry[key] = json.loads(runner(["get", "--raw", GUEST_PATH % (ns, name, sub)]))
            except (KubectlError, ValueError) as exc:
                snap.errors.append("guest %s/%s %s: %s" % (ns, name, sub, exc))
        snap.guest[(ns, name)] = entry
    return snap
