from harvester_reports.rules.base import Result, Rule

SUSE_WIN = "https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html"
KV_HW = "https://kubevirt.io/user-guide/compute/virtual_hardware/"
KV_NET = "https://kubevirt.io/user-guide/network/interfaces_and_networks/"
KV_CPU = "https://kubevirt.io/user-guide/compute/dedicated_cpu_resources/"

RECOMMENDED_HYPERV = ("relaxed", "vapic", "spinlocks", "vpindex", "synic", "synictimer", "ipi", "runtime", "reset")
RECOMMENDED_TIMERS = {"hpet": {"present": False}, "hyperv": {}, "pit": {"tickPolicy": "delay"},
                      "rtc": {"tickPolicy": "catchup"}}
EMULATED_NICS = ("e1000", "e1000e", "rtl8139", "ne2k_pci", "pcnet")


def ok(detail=""):
    return Result("pass", detail)


def bad(detail):
    return Result("finding", detail)


def na(detail=""):
    return Result("na", detail)


def _emulated_nic(vm, cfg):
    models = [n["name"] + "=" + n["model"] for n in vm.nics if n["model"] in EMULATED_NICS]
    return bad(", ".join(models)) if models else ok()


def _emulated_disk(vm, cfg):
    disks = [d["name"] + "=" + d["bus"] for d in vm.disks if d["kind"] != "cdrom" and d["bus"] in ("sata", "ide")]
    return bad(", ".join(disks)) if disks else ok()


def _win_hyperv(vm, cfg):
    if vm.os_family == "unknown":
        return na("OS unknown")
    if vm.os_family != "windows":
        return ok()
    missing = [f for f in RECOMMENDED_HYPERV if f not in vm.hyperv]
    return bad("missing: " + ", ".join(missing)) if missing else ok()


def _win_timers(vm, cfg):
    if vm.os_family == "unknown":
        return na("OS unknown")
    if vm.os_family != "windows":
        return ok()
    wrong = [t for t, v in RECOMMENDED_TIMERS.items()
            if t not in vm.timers or any((vm.timers[t] or {}).get(k) != x for k, x in v.items())]
    return bad("not as recommended: " + ", ".join(wrong)) if wrong else ok()


def _single_queue(vm, cfg):
    if vm.vcpu < cfg["multiqueue_min_vcpu"] or not any(n["model"] == "virtio" for n in vm.nics):
        return ok()
    return ok() if vm.multiqueue else bad("%d vCPU, one queue per NIC" % vm.vcpu)


def _cpu_limit(vm, cfg):
    if vm.cpu_limit is None:
        return na("no CPU limit set")
    return bad("limit %g = %d vCPU" % (vm.cpu_limit, vm.vcpu)) if vm.cpu_limit <= vm.vcpu else ok()


def _dc_sizing(vm, cfg):
    if vm.dc_candidate and vm.os_family == "unknown":
        return na("OS unknown")
    if not vm.is_dc:
        return ok()
    if vm.memory_gib == 0:
        return na("memory unknown")
    if vm.vcpu < cfg["dc_min_vcpu"] or vm.memory_gib < cfg["dc_min_memory_gib"]:
        return bad("%d vCPU / %g GiB" % (vm.vcpu, vm.memory_gib))
    return ok()


def _agent(vm, cfg):
    if vm.agent_connected is None:
        return na("VM not running")
    return ok() if vm.agent_connected else bad("guest agent not connected")


def _large_vm(vm, cfg):
    if vm.memory_gib == 0:
        return na("memory unknown")
    large = vm.vcpu >= cfg["large_vm_vcpu"] or vm.memory_gib >= cfg["large_vm_memory_gib"]
    if not large:
        return ok()
    return ok() if vm.dedicated_cpu else bad("%d vCPU / %g GiB without dedicated CPU placement" % (vm.vcpu, vm.memory_gib))


VM_RULES = [
    Rule("HW-EMULATED-NIC", "Emulated network card", "critical", "all VMs",
         "Emulated NICs (e1000, rtl8139) are single-queue, emulated in user space and much slower than virtio.",
         "Install the VirtIO/VMDP network driver in the guest, then set `model: virtio` on the interface.",
         True, [KV_NET], check=_emulated_nic),
    Rule("HW-EMULATED-DISK", "Emulated disk bus", "critical", "all VMs",
         "SATA and IDE disks are emulated: higher latency and CPU cost than virtio.",
         "Install the VirtIO/VMDP storage driver (initialise it with a temporary virtio disk), then set `bus: virtio`.",
         True, [KV_HW], check=_emulated_disk),
    Rule("WIN-HYPERV", "Windows without the recommended Hyper-V enlightenments", "warning", "Windows VMs",
         "Windows uses costly emulated timer and interrupt paths without the enlightenments; they are not enabled by default.",
         "spec.template.spec.domain.features.hyperv: relaxed, vapic, spinlocks (8191), vpindex, synic, synictimer, ipi, runtime, reset.",
         True, [SUSE_WIN], check=_win_hyperv),
    Rule("WIN-TIMERS", "Windows clock timers not as recommended", "warning", "Windows VMs",
         "The recommended timers avoid HPET emulation and keep time stable under load.",
         "spec.template.spec.domain.clock.timer: hpet {present: false}, hyperv {}, pit {tickPolicy: delay}, rtc {tickPolicy: catchup}.",
         True, [SUSE_WIN], check=_win_timers),
    Rule("NET-SINGLE-QUEUE", "Single network queue on a multi-vCPU VM", "info", "VMs with 4 vCPU or more",
         "With one queue, all receive traffic goes through one vCPU and one vhost thread; bursts cause drops.",
         "spec.template.spec.domain.devices.networkInterfaceMultiqueue: true (pilot first).",
         True, [KV_NET], check=_single_queue),
    Rule("CPU-LIMIT-EQ-VCPU", "CPU limit equal to the vCPU count", "info", "all VMs",
         "The compute container quota also carries QEMU's own threads (emulator, I/O, vhost); the guest can be throttled.",
         "Check throttling (container_cpu_cfs_throttled_periods_total); size vCPU with headroom or review the CPU overcommit setting.",
         False, [KV_CPU], check=_cpu_limit),
    Rule("DC-SIZING", "Undersized domain controller", "warning", "domain controllers",
         "Domain controllers need headroom for updates, Group Policy and authentication bursts.",
         "At least 4 vCPU and 8 GiB; stagger the update windows of the DCs of a domain.",
         True, [SUSE_WIN], check=_dc_sizing),
    Rule("AGENT-MISSING", "Guest agent not connected", "warning", "running VMs",
         "Without the agent, soft reboot, guest information and graceful shutdown do not work reliably.",
         "Install and start the QEMU guest agent (part of VMDP for Windows).",
         False, [KV_HW], check=_agent),
    Rule("LARGE-VM-PLACEMENT", "Large VM without dedicated CPU placement", "info", "large VMs",
         "Large VMs share host CPUs with every other VM and can span host NUMA nodes.",
         "For latency-sensitive large VMs: enable the CPU manager on at least two nodes and set dedicatedCpuPlacement: true.",
         True, [KV_CPU], check=_large_vm),
]

RULES_BY_ID = {r.id: r for r in VM_RULES}
