"""Normalise raw objects into one record per VM and cluster facts."""
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from harvester_reports.errors import make_error
from harvester_reports.snapshot import Snapshot

UNITS = {
    "Ki": 1 / 1024 ** 2, "Mi": 1 / 1024, "Gi": 1, "Ti": 1024, "Pi": 1024 ** 2, "Ei": 1024 ** 3,
    "k": 1e3 / 1024 ** 3, "K": 1e3 / 1024 ** 3, "M": 1e6 / 1024 ** 3, "G": 1e9 / 1024 ** 3,
    "T": 1e12 / 1024 ** 3, "P": 1e15 / 1024 ** 3, "E": 1e18 / 1024 ** 3, "m": 1e-3 / 1024 ** 3,
}
# 2-letter binary suffixes first so e.g. "Ki" is not mistaken for a bare "K"/"k".
UNIT_SUFFIXES = ("Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "k", "K", "M", "G", "T", "P", "E", "m")
CPU_UNITS = {"n": 1e-9, "u": 1e-6, "m": 1e-3}
VMWARE_OUI = ("00:50:56", "00:0c:29", "00:05:69")


def parse_quantity_gib(q) -> float:
    """Parse a Kubernetes quantity (binary/decimal suffix or exponent notation) into GiB."""
    s = str(q)
    for unit in UNIT_SUFFIXES:
        if s.endswith(unit):
            return float(s[: -len(unit)]) * UNITS[unit]
    return float(s) / 1024 ** 3  # plain number, including "1e3" exponent notation


def parse_cpu(q) -> float:
    s = str(q)
    for unit, scale in CPU_UNITS.items():
        if s.endswith(unit):
            return float(s[: -len(unit)]) * scale
    return float(s)


@dataclass
class VMRecord:
    namespace: str
    name: str
    os_family: str = "unknown"
    os_name: str = ""
    running: bool = False
    node: str = ""
    vcpu: int = 1
    sockets: int = 1
    cores: int = 1
    threads: int = 1
    memory_gib: float = 0.0
    cpu_model: str = ""
    dedicated_cpu: bool = False
    numa: bool = False
    io_threads_policy: str = ""
    hyperv: Set[str] = field(default_factory=set)
    timers: Dict[str, dict] = field(default_factory=dict)
    nics: List[dict] = field(default_factory=list)
    multiqueue: bool = False
    disks: List[dict] = field(default_factory=list)
    cpu_limit: Optional[float] = None
    cpu_request: Optional[float] = None
    qos_class: str = ""
    machine_type: str = ""
    firmware: str = "bios"
    eviction_strategy: str = ""
    agent_connected: Optional[bool] = None
    drivers: List[dict] = field(default_factory=list)
    vmware_origin: bool = False
    is_dc: bool = False
    dc_candidate: bool = False
    anti_affinity: bool = False
    metrics: Dict[str, float] = field(default_factory=dict)
    # 0.3.0: guest OS version as reported by the guest agent (Windows: versionId and build number)
    os_version_id: str = ""
    os_kernel_release: str = ""
    cpu_features: List[dict] = field(default_factory=list)  # {"name", "policy"}, policy defaults to require
    termination_grace_seconds: Optional[int] = None  # VM spec value only, see WIN-SHUTDOWN-GRACE
    vmi_termination_grace_seconds: Optional[int] = None  # VMI spec value: what is actually in effect while running
    reserved_memory_gib: Optional[float] = None  # limits.memory - guest memory, else the annotation
    panic_devices: List[str] = field(default_factory=list)  # models

    @property
    def key(self) -> Tuple[str, str]:
        return (self.namespace, self.name)


@dataclass
class ClusterFacts:
    nodes: List[dict] = field(default_factory=list)
    nads: List[dict] = field(default_factory=list)
    migration_bandwidth: Optional[str] = None
    overcommit: Dict[str, int] = field(default_factory=dict)
    version: Optional[str] = None
    errors: List[dict] = field(default_factory=list)  # structured errors, see errors.py
    vmi_read: bool = True
    default_cpu_model: Optional[str] = None  # KubeVirt cpuModel; "" = unset (host-model), None = not read
    default_grace_seconds: Optional[int] = None  # default-vm-termination-grace-period-seconds
    migration_network: Optional[str] = None  # vm-migration-network; "" = empty or absent, None = not read
    additional_guest_memory_overhead_ratio: Optional[float] = None  # None = absent/unreadable; see settings_read
    settings_read: bool = False  # "Setting" kind was collected at all, see WIN-RESERVED-MEMORY


def _os_family(vm: dict, vmi: dict) -> Tuple[str, str]:
    info = (vmi.get("status") or {}).get("guestOSInfo") or {}
    label = ((vm.get("metadata") or {}).get("labels") or {}).get("harvesterhci.io/os", "")
    pretty = info.get("prettyName") or ""
    os_id = info.get("id") or ""
    if os_id == "mswindows" or label == "windows":
        return "windows", pretty
    if os_id or label:
        return "linux", pretty
    return "unknown", pretty


def _reserved_memory_gib(meta: dict, dom: dict, lim: dict) -> Optional[float]:
    """The Harvester mutator sets guest = limits.memory - reserved (annotation, else 100Mi), so the
    difference is what is applied; the annotation alone is the fallback when guest memory is absent."""
    guest = (dom.get("memory") or {}).get("guest")
    if guest and "memory" in lim:
        return parse_quantity_gib(lim["memory"]) - parse_quantity_gib(guest)
    ann = (meta.get("annotations") or {}).get("harvesterhci.io/reservedMemory")
    return parse_quantity_gib(ann) if ann else None


def _classify_dc(r: "VMRecord", config: dict) -> None:
    """A DC candidate is a name match that is not known to be Linux; a confirmed DC also needs Windows."""
    name_matches = any(re.search(p, r.name, re.I) for p in config["dc_name_patterns"])
    r.dc_candidate = name_matches and r.os_family != "linux"
    r.is_dc = name_matches and r.os_family == "windows"


def _vm_record(vm: dict, vmi: Optional[dict], config: dict) -> VMRecord:
    meta = vm.get("metadata") or {}
    tmpl = ((vm.get("spec") or {}).get("template") or {}).get("spec") or {}
    dom = tmpl.get("domain") or {}
    cpu = dom.get("cpu") or {}
    dev = dom.get("devices") or {}
    res = dom.get("resources") or {}
    vmi = vmi or {}
    status = vmi.get("status") or {}
    r = VMRecord(namespace=meta.get("namespace", ""), name=meta.get("name", ""))
    r.os_family, r.os_name = _os_family(vm, vmi)
    info = status.get("guestOSInfo") or {}
    r.os_version_id, r.os_kernel_release = str(info.get("versionId") or ""), str(info.get("kernelRelease") or "")
    r.running = status.get("phase") == "Running"
    r.node = status.get("nodeName", "")
    r.sockets, r.cores, r.threads = (int(cpu.get(k) or 1) for k in ("sockets", "cores", "threads"))
    r.vcpu = r.sockets * r.cores * r.threads
    lim, req = res.get("limits") or {}, res.get("requests") or {}
    mem = (dom.get("memory") or {}).get("guest") or req.get("memory") or lim.get("memory")
    r.memory_gib = parse_quantity_gib(mem) if mem else 0.0
    r.cpu_model = cpu.get("model", "")
    r.cpu_features = [{"name": f.get("name", ""), "policy": f.get("policy") or "require"}
                      for f in cpu.get("features") or []]
    grace = tmpl.get("terminationGracePeriodSeconds")
    r.termination_grace_seconds = int(grace) if grace is not None else None
    vmi_grace = (vmi.get("spec") or {}).get("terminationGracePeriodSeconds")
    r.vmi_termination_grace_seconds = int(vmi_grace) if vmi_grace is not None else None
    r.reserved_memory_gib = _reserved_memory_gib(meta, dom, lim)
    r.panic_devices = [p.get("model", "") for p in dev.get("panicDevices") or []]
    r.dedicated_cpu = bool(cpu.get("dedicatedCpuPlacement"))
    r.numa = "numa" in cpu
    r.io_threads_policy = dom.get("ioThreadsPolicy", "")
    hyperv_cfg = (dom.get("features") or {}).get("hyperv") or {}
    r.hyperv = {k for k, v in hyperv_cfg.items() if not (isinstance(v, dict) and v.get("enabled") is False)}
    r.timers = ((dom.get("clock") or {}).get("timer") or {})
    nets = {n.get("name"): (n.get("multus") or {}).get("networkName", "pod" if "pod" in n else "")
            for n in tmpl.get("networks") or []}
    for i in dev.get("interfaces") or []:
        r.nics.append({"name": i.get("name"), "model": i.get("model", "virtio"),
                       "network": nets.get(i.get("name"), ""), "mac": i.get("macAddress", "")})
    r.multiqueue = bool(dev.get("networkInterfaceMultiqueue"))
    for d in dev.get("disks") or []:
        kind = next((k for k in ("disk", "cdrom", "lun") if k in d), "disk")
        r.disks.append({"name": d.get("name"), "kind": kind, "bus": (d.get(kind) or {}).get("bus", "virtio"),
                        "cache": d.get("cache", ""), "error_policy": d.get("errorPolicy", "")})
    r.cpu_limit = parse_cpu(lim["cpu"]) if "cpu" in lim else None
    r.cpu_request = parse_cpu(req["cpu"]) if "cpu" in req else None
    r.qos_class = status.get("qosClass", "")
    r.machine_type = (dom.get("machine") or {}).get("type", "")
    r.firmware = "efi" if "efi" in ((dom.get("firmware") or {}).get("bootloader") or {}) else "bios"
    r.eviction_strategy = tmpl.get("evictionStrategy", "")
    if r.running:
        r.agent_connected = any(c.get("type") == "AgentConnected" and c.get("status") == "True"
                                for c in status.get("conditions") or [])
    r.vmware_origin = any(n["mac"].lower().startswith(VMWARE_OUI) for n in r.nics)
    r.anti_affinity = bool(((tmpl.get("affinity") or {}).get("podAntiAffinity")))
    return r


def _cluster(snap: Snapshot) -> ClusterFacts:
    c = ClusterFacts(errors=list(snap.errors), vmi_read="VirtualMachineInstance" in snap.objects,
                      settings_read="Setting" in snap.objects)
    for n in snap.objects.get("Node", []):
        cap = (n.get("status") or {}).get("capacity") or {}
        c.nodes.append({"name": n["metadata"]["name"], "cpu": parse_cpu(cap.get("cpu", 0)),
                        "memory_gib": parse_quantity_gib(cap.get("memory", "0"))})
    for nad in snap.objects.get("NetworkAttachmentDefinition", []):
        try:
            conf = json.loads((nad.get("spec") or {}).get("config") or "{}")
        except ValueError:
            conf = {}
        c.nads.append({"namespace": nad["metadata"].get("namespace", ""), "name": nad["metadata"]["name"],
                       "type": conf.get("type", ""), "disable_container_interface": conf.get("disableContainerInterface")})
    for kv in snap.objects.get("KubeVirt", []):
        mig = ((kv.get("spec") or {}).get("configuration") or {}).get("migrations") or {}
        c.migration_bandwidth = str(mig["bandwidthPerMigration"]) if "bandwidthPerMigration" in mig else ""
        c.default_cpu_model = ((kv.get("spec") or {}).get("configuration") or {}).get("cpuModel") or ""
    if c.settings_read:
        c.migration_network = ""
    for s in snap.objects.get("Setting", []):
        name, value = s["metadata"]["name"], s.get("value") or s.get("default") or ""
        if name == "overcommit-config" and value:
            try:
                c.overcommit = json.loads(value)
            except ValueError:
                pass
        if name == "server-version":
            c.version = value
        if name == "vm-migration-network":
            c.migration_network = value
        if name == "default-vm-termination-grace-period-seconds" and str(value).strip().isdigit():
            c.default_grace_seconds = int(value)
        if name == "additional-guest-memory-overhead-ratio" and value:
            try:
                c.additional_guest_memory_overhead_ratio = float(value)
            except ValueError:
                pass  # unreadable: left at None, the per-VM reserved-memory logic applies
    return c


def build_model(snap: Snapshot, config: dict):
    vmis = {(o["metadata"].get("namespace"), o["metadata"]["name"]): o
            for o in snap.objects.get("VirtualMachineInstance", [])}
    vms = []
    for vm in snap.objects.get("VirtualMachine", []):
        meta = vm.get("metadata") or {}
        ns, name = meta.get("namespace", ""), meta.get("name", "")
        try:
            vms.append(_vm_record(vm, vmis.get((ns, name)), config))
        except Exception as exc:  # malformed object: skip it, do not abort the whole report
            snap.errors.append(make_error("vm_parse_failed", "VM %s/%s: %s" % (ns, name, exc),
                                          kind="VirtualMachine", target="%s/%s" % (ns, name)))
    for r in vms:
        g = snap.guest.get(r.key) or {}
        os_ = (g.get("osinfo") or {}).get("os") or {}
        if r.os_family == "unknown" and os_.get("id"):
            r.os_family = "windows" if os_["id"] == "mswindows" else "linux"
        if os_.get("prettyName") and not r.os_name:
            r.os_name = os_["prettyName"]
        if not r.os_version_id:
            r.os_version_id = str(os_.get("versionId") or "")
        if not r.os_kernel_release:
            r.os_kernel_release = str(os_.get("kernelRelease") or "")
        _classify_dc(r, config)
    vms.sort(key=lambda v: v.key)
    return vms, _cluster(snap)
