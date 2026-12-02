from harvester_reports.rules.base import Result, Rule
from harvester_reports.rules.common import HV_MIG_NET, KV_HW, KV_MIG, SUSE_WIN
from harvester_reports.rules.common import windows_scope as _windows_scope_tuple

KV_NET = "https://kubevirt.io/user-guide/network/interfaces_and_networks/"
KV_CPU = "https://kubevirt.io/user-guide/compute/dedicated_cpu_resources/"
KV_DISK = "https://kubevirt.io/user-guide/storage/disks_and_volumes/"
QEMU_HV = "https://www.qemu.org/docs/master/system/i386/hyperv.html"
LIBVIRT_DISK = "https://libvirt.org/formatdomain.html#hard-drives-floppy-disks-cdroms"
RH_INVTSC = "https://bugzilla.redhat.com/show_bug.cgi?id=2100054"
KV_CLOCK = "https://kubevirt.io/user-guide/compute/virtual_hardware/#clock"
# the original troubleshoot URL for this topic (time-service-configuration-tools-settings) 404s;
# this is its current location under the Windows Time Service docs, same content.
MS_TIME = "https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings"

RECOMMENDED_HYPERV = ("relaxed", "vapic", "spinlocks", "vpindex", "synic", "synictimer", "ipi", "runtime", "reset")
RECOMMENDED_TIMERS = {"hpet": {"present": False}, "hyperv": {}, "pit": {"tickPolicy": "delay"},
                      "rtc": {"tickPolicy": "catchup"}}
EMULATED_NICS = ("e1000", "e1000e", "rtl8139", "ne2k_pci", "pcnet")
# writeback keeps guest writes in the host page cache until the guest flushes; unsafe ignores flushes
# (not a KubeVirt value, checked in case a hook or an older API let it through).
RISKY_CACHE = ("writeback", "unsafe")
# report and ignore hand I/O errors to the guest or drop them; enospace does the same for every error
# but a full host disk. KubeVirt's default (stop) pauses the VM until the storage path recovers.
RISKY_ERROR_POLICY = ("ignore", "report", "enospace")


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


def _utc_offset(seconds):
    sign = "-" if seconds < 0 else "+"
    hours, minutes = divmod(abs(seconds) // 60, 60)
    return "%s%02d:%02d" % (sign, hours, minutes)


def _launcher_lacks_tzdata(vm, cfg):
    """True only when the launcher image is known (reported by a running VMI) and matches a
    registry/repository prefix listed in launcher_images_without_tzdata; an unknown image (VM not
    running, or the field was not reported) is not assumed to be one of them."""
    return bool(vm.launcher_image) and any(vm.launcher_image.startswith(p)
                                           for p in cfg["launcher_images_without_tzdata"])


def _win_clock_utc(vm, cfg):
    out = _windows_scope(vm)
    if out:
        return out
    if vm.clock_timezone:
        if _launcher_lacks_tzdata(vm, cfg):
            return bad("clock.timezone is ignored by this virt-launcher image (no time zone data); "
                      "the guest boots with a UTC clock")
        return ok()
    if vm.guest_timezone_offset_seconds is None:
        return bad("guest time zone not reported; no finding if the guest uses UTC or sets RealTimeIsUniversal=1")
    if vm.guest_timezone_offset_seconds == 0:
        return ok()
    return bad("guest reports %s (UTC%s) but the VM clock is UTC: wrong by that offset at every boot until "
              "Windows Time corrects it" % (vm.guest_timezone_zone or "unknown zone",
                                            _utc_offset(vm.guest_timezone_offset_seconds)))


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


def _windows_scope(vm):
    """None when the VM is Windows (rule applies), else the Result for a VM out of scope."""
    out = _windows_scope_tuple(vm)
    if out is None:
        return None
    status, detail = out
    return na(detail) if status == "na" else ok()


def _migration_single_stream(vm, cfg):
    if vm.cpu_limit is None:
        return ok()
    if vm.memory_gib == 0:
        return na("memory unknown")
    if vm.memory_gib < cfg["large_vm_migration_memory_gib"]:
        return ok()
    return bad("%g GiB with a CPU limit of %g: single-stream migration" % (vm.memory_gib, vm.cpu_limit))


def _panic_device(vm, cfg):
    out = _windows_scope(vm)
    if out:
        return out
    return bad("panicDevices: hyperv") if "hyperv" in vm.panic_devices else ok()


def _disk_cache_policy(vm, cfg):
    wrong = []
    for d in vm.disks:
        if d.get("cache") in RISKY_CACHE:
            wrong.append("%s cache=%s" % (d["name"], d["cache"]))
        if d.get("error_policy") in RISKY_ERROR_POLICY:
            wrong.append("%s errorPolicy=%s" % (d["name"], d["error_policy"]))
    return bad(", ".join(wrong)) if wrong else ok()


def _invtsc_windows(vm, cfg):
    out = _windows_scope(vm)
    if out:
        return out
    hit = [f for f in vm.cpu_features if f.get("name") == "invtsc" and f.get("policy") in ("require", "force")]
    return bad("invtsc policy %s" % hit[0]["policy"]) if hit else ok()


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
    Rule("WIN-CLOCK-UTC", "Windows VM clock presented in UTC", "warning", "Windows VMs",
         "KubeVirt presents the RTC in UTC when spec.domain.clock is absent or set to utc; Windows reads the RTC "
         "as local time unless the registry value HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation"
         "\\RealTimeIsUniversal is set to 1, so every boot starts off by the guest's UTC offset (one hour behind "
         "in CET, two in CEST) until Windows Time corrects it; a member server syncing from a domain controller "
         "runs with a wrong clock until it reaches it (Kerberos tolerates 5 minutes). spec.domain.clock.timezone "
         "only works around it on a virt-launcher image that ships time zone data: images listed in "
         "launcher_images_without_tzdata (default: the Harvester 1.9.x sles/16.0 image) silently fall back to "
         "UTC with the same lag, so a timezone set on one of them is a finding, not a pass; an unknown image is "
         "not assumed to be one of them. Absent a VM timezone, checked against the guest's own time zone, "
         "reported only by a connected live guest agent (never from a support bundle): a zero offset passes, "
         "and an unreported guest time zone is a finding since RealTimeIsUniversal cannot be checked from here.",
         "Set RealTimeIsUniversal=1 in the guest (HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation, "
         "for example by Group Policy) and leave the VM clock in UTC: a guest reboot applies it, no VM spec "
         "change or restart from Harvester needed. spec.template.spec.domain.clock.timezone (for example "
         "Europe/Berlin) is an alternative only on a virt-launcher image known to carry time zone data "
         "(Harvester 1.8 and earlier); it needs a restart from Harvester, and do not change the clock of a VM "
         "whose guest already compensates.",
         True, [KV_CLOCK, MS_TIME], check=_win_clock_utc),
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
    Rule("MIGRATION-SINGLE-STREAM", "Large VM migrated over a single stream", "info",
         "VMs with a CPU limit and 32 GiB or more",
         "KubeVirt disables multi-threaded migration for a VM with a CPU limit (always set by Harvester); "
         "a large VM that dirties memory quickly may not converge over one stream.",
         "Use a dedicated vm-migration-network, allow auto-converge and size completionTimeoutPerGiB in the "
         "kubevirt-migration setting; migrate busy VMs in quiet hours.",
         False, [KV_MIG, HV_MIG_NET], check=_migration_single_stream),
    Rule("PANIC-DEVICE", "Hyper-V panic device on a Windows VM", "warning", "Windows VMs",
         "QEMU documents that the Hyper-V crash notification, with the default action, blocks crash dump "
         "generation by Windows: a blue screen leaves no dump to analyse.",
         "Remove the hyperv entry from spec.template.spec.domain.devices.panicDevices.",
         True, [QEMU_HV], check=_panic_device),
    Rule("DISK-CACHE-POLICY", "Disk cache or error policy deviating from the safe defaults", "warning", "all VMs",
         "cache writeback (or unsafe) keeps acknowledged writes in the host page cache, lost if the host fails; "
         "errorPolicy report, ignore or enospace passes storage errors to the guest (or drops them) instead of "
         "pausing the VM until the path recovers, which risks file system damage.",
         "Remove cache and errorPolicy from the disk to get KubeVirt's defaults (cache none, errorPolicy stop).",
         True, [KV_DISK, LIBVIRT_DISK], check=_disk_cache_policy),
    Rule("INVTSC-WINDOWS", "Invariant TSC required on a Windows VM", "warning", "Windows VMs",
         "Red Hat states that KVM does not support Windows guests with invtsc; it also restricts live migration.",
         "Remove the invtsc entry from spec.template.spec.domain.cpu.features.",
         True, [RH_INVTSC], check=_invtsc_windows),
]

RULES_BY_ID = {r.id: r for r in VM_RULES}
