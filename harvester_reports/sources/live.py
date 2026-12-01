"""Read a live cluster through kubectl, read-only."""
import datetime
import json
import os
import subprocess
import tempfile
from typing import Callable, List, Optional

from harvester_reports.errors import ConfigError, SourceError, make_error
from harvester_reports.snapshot import Snapshot, slim_launcher_pod

# kind -> kubectl resource name
RESOURCES = {
    "VirtualMachine": "virtualmachines.kubevirt.io",
    "VirtualMachineInstance": "virtualmachineinstances.kubevirt.io",
    "KubeVirt": "kubevirts.kubevirt.io",
    "Node": "nodes",
    "NetworkAttachmentDefinition": "network-attachment-definitions.k8s.cni.cncf.io",
    "Setting": "settings.harvesterhci.io",
    # 0.4.0
    "VirtualMachineInstanceMigration": "virtualmachineinstancemigrations.kubevirt.io",
    "PersistentVolumeClaim": "persistentvolumeclaims",
    "StorageClass": "storageclasses.storage.k8s.io",
    "VirtualMachineBackup": "virtualmachinebackups.harvesterhci.io",
    "LonghornVolume": "volumes.longhorn.io",
    "LonghornSetting": "settings.longhorn.io",
    "VlanConfig": "vlanconfigs.network.harvesterhci.io",
    "ClusterNetwork": "clusternetworks.network.harvesterhci.io",
    "LauncherPod": "pods",
}
# kind -> label selector: only virt-launcher pods are listed, and only their scheduling fields kept
SELECTORS = {"LauncherPod": "kubevirt.io=virt-launcher"}
# kinds whose API may not exist on a cluster (Longhorn not installed): absence is not an error
OPTIONAL = ("LonghornVolume", "LonghornSetting")
NO_RESOURCE = "the server doesn't have a resource type"
GUEST_PATH = "/apis/subresources.kubevirt.io/v1/namespaces/%s/virtualmachineinstances/%s/%s"
KUBECTL_NOT_FOUND = "kubectl not found in PATH: install kubectl or use --bundle"
REDACTED = "[line redacted]"
_SENSITIVE = ("token", "authorization", "password", "bearer", "secret")


class KubectlError(Exception):
    """One kubectl call failed; recorded as a partial error, the audit goes on."""

    def __init__(self, message: str, code: str = "read_failed"):
        super().__init__(message)
        self.code = code


def redact(text: str) -> str:
    """Drop every stderr line that may carry a credential."""
    return "\n".join(REDACTED if any(s in line.lower() for s in _SENSITIVE) else line
                     for line in text.splitlines())


def make_runner(kubeconfig: str, context: Optional[str], cache_dir: str,
                timeout: float = 60) -> Callable[[List[str]], str]:
    """kubectl with an explicit kubeconfig, a private cache and a minimal environment
    (no KUBECONFIG, no ~/.kube: HOME points at the private cache directory)."""
    base = ["kubectl", "--kubeconfig", kubeconfig]
    if context:
        base += ["--context", context]
    base += ["--cache-dir", cache_dir]
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": cache_dir}

    def run(args: List[str]) -> str:
        if args[0] != "get":
            raise KubectlError("refusing non read-only verb: %s" % args[0])
        try:
            proc = subprocess.run(base + args, capture_output=True, text=True, timeout=timeout, env=env)
        except FileNotFoundError:
            raise SourceError(KUBECTL_NOT_FOUND, code="kubectl_missing")
        except subprocess.TimeoutExpired:
            raise KubectlError("kubectl timed out after %ss" % timeout, code="read_timeout")
        if proc.returncode != 0:
            raise KubectlError(redact(proc.stderr.strip()) or "kubectl exit %d" % proc.returncode)
        return proc.stdout

    return run


def _agent_connected(vmi: dict) -> bool:
    for cond in (vmi.get("status") or {}).get("conditions") or []:
        if cond.get("type") == "AgentConnected" and cond.get("status") == "True":
            return True
    return False


def _get_json(runner, args):
    try:
        return json.loads(runner(args))
    except ValueError:
        raise KubectlError("kubectl returned invalid JSON")


def _read(runner: Callable[[List[str]], str], guest: bool) -> Snapshot:
    snap = Snapshot(source="live",
                    collected_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    for kind, resource in RESOURCES.items():
        args = ["get", resource, "-A", "-o", "json"]
        if kind in SELECTORS:
            args[2:2] = ["-l", SELECTORS[kind]]
        try:
            items = _get_json(runner, args).get("items") or []
        except KubectlError as exc:
            if kind in OPTIONAL and NO_RESOURCE in str(exc):
                continue
            snap.errors.append(make_error(exc.code, "%s: %s" % (kind, exc), kind=kind))
            continue
        if kind == "LauncherPod":
            items = [slim_launcher_pod(p) for p in items if (p.get("status") or {}).get("phase") == "Running"]
        snap.add(kind, items)
    if not snap.objects:
        first = snap.errors[0]
        raise SourceError(first["message"], code=first["code"])
    if not guest:
        return snap
    for vmi in snap.objects.get("VirtualMachineInstance", []):
        if not _agent_connected(vmi):
            continue
        ns, name = vmi["metadata"]["namespace"], vmi["metadata"]["name"]
        entry = {}
        for sub, key in (("guestosinfo", "osinfo"),):
            try:
                entry[key] = _get_json(runner, ["get", "--raw", GUEST_PATH % (ns, name, sub)])
            except KubectlError as exc:
                code = "read_timeout" if exc.code == "read_timeout" else "guest_info_failed"
                snap.errors.append(make_error(code, "guest %s/%s %s: %s" % (ns, name, sub, exc),
                                              kind="VirtualMachineInstance", target="%s/%s" % (ns, name)))
        snap.guest[(ns, name)] = entry
    return snap


def load_live(kubeconfig: Optional[str] = None, context: Optional[str] = None, guest: bool = True,
              runner: Optional[Callable[[List[str]], str]] = None, timeout: float = 60) -> Snapshot:
    if runner is not None:
        return _read(runner, guest)
    if not kubeconfig:
        raise ConfigError("a kubeconfig path is required for a live audit")
    with tempfile.TemporaryDirectory(prefix="harvester-reports-") as cache_dir:
        return _read(make_runner(kubeconfig, context, cache_dir, timeout), guest)
