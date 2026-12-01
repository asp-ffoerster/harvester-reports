"""0.4.0 Windows and SQL Server rules."""
import re

from harvester_reports.rules.base import Rule
from harvester_reports.rules.common import KV_HW, SUSE_WIN, evaluate, windows_scope

KV_MEM_HOTPLUG = "https://kubevirt.io/user-guide/compute/memory_hotplug/"
KV_CPU_HOTPLUG = "https://kubevirt.io/user-guide/compute/cpu_hotplug/"
KV_NUMA = "https://kubevirt.io/user-guide/compute/numa/"
VMDP = "https://github.com/SUSE/vmdp/releases"
MS_SQL_LIMITS = "https://learn.microsoft.com/en-us/sql/sql-server/compute-capacity-limits-by-edition-of-sql-server"
MS_WIN_REQ = "https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements"

EPS_GIB = 1 / 64  # 16 MiB: units in the VMI status mix decimal and binary suffixes
FIRST_TPM_BUILD = 20348  # Windows Server 2022 (Windows 11 is 22000)
SQL_STANDARD_SOCKETS = 4
SQL_MAX_LP_PER_NUMA = 64


def _memory_hotplug(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        boot, cur, req, top = vm.memory_at_boot_gib, vm.memory_current_gib, vm.memory_requested_gib, vm.memory_max_guest_gib
        if boot is not None and cur is not None and cur > boot + EPS_GIB:
            return ("finding", "memory hot-added: %g GiB at boot, %g GiB now (no VMDP virtio-mem driver)" % (boot, cur),
                    "critical")
        if vm.hot_memory_change or (req is not None and cur is not None and req > cur + EPS_GIB):
            return ("finding", "memory hotplug requested (%s GiB): the guest has no driver for it"
                    % ("%g" % req if req is not None else "?"), "warning")
        if top is not None and vm.memory_gib and top > vm.memory_gib + EPS_GIB:
            return ("finding", "maxGuest %g GiB above guest memory %g GiB: memory can be hot-plugged without a driver"
                    % (top, vm.memory_gib), "info")
        if top is None and boot is None:
            return ("na", "memory hotplug state unknown (VM not running)")
        return ("pass", "")
    return evaluate("WIN-MEMORY-HOTPLUG-NO-DRIVER", "warning", vms, check)


def _sql_sockets(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        if vm.sockets > SQL_STANDARD_SOCKETS:
            return ("finding", "%d sockets: SQL Server Standard uses at most %d" % (vm.sockets, SQL_STANDARD_SOCKETS), "warning")
        if vm.sockets > 1:
            return ("finding", "%d sockets (CPU hotplug adds sockets): prefer cores" % vm.sockets, "info")
        return ("pass", "")
    return evaluate("WIN-SQL-SOCKET-LIMIT", "warning", vms, check)


def _sql_64lp(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        if vm.vcpu > SQL_MAX_LP_PER_NUMA and not vm.numa:
            return ("finding", "%d vCPU in one NUMA node" % vm.vcpu)
        return ("pass", "")
    return evaluate("WIN-SQL-64LP-NUMA", "critical", vms, check)


def _recent_windows(vm):
    """True for Windows Server 2022 / Windows 11 and later, False for older, None when unknown."""
    m = re.match(r"\d+", vm.os_kernel_release)
    if m:
        return int(m.group()) >= FIRST_TPM_BUILD
    if not vm.os_name and not vm.os_version_id:
        return None
    return bool(re.search(r"2022|2025|Windows 11", vm.os_name)) or vm.os_version_id in ("2022", "2025", "11")


def _tpm(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        recent = _recent_windows(vm)
        if recent is None:
            return ("na", "Windows version unknown")
        if not recent:
            return ("pass", "")
        notes = []
        if not vm.tpm:
            notes.append("no TPM")
        elif vm.tpm == "ephemeral":
            notes.append("non-persistent TPM (state lost at each restart)")
        if vm.firmware != "efi" or not vm.secure_boot:
            notes.append("no EFI Secure Boot")
        return ("finding", ", ".join(notes)) if notes else ("pass", "")
    return evaluate("WIN-TPM-NOT-PERSISTENT", "info", vms, check)


def _leftovers(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        items = ["USB tablet" for i in vm.inputs if i.get("type") == "tablet" and i.get("bus") == "usb"][:1]
        for d in vm.disks:
            if d.get("kind") != "cdrom":
                continue
            if d.get("source") in ("persistentVolumeClaim", "dataVolume"):
                items.append("CD-ROM %s on volume %s" % (d["name"], d.get("claim") or "?"))
            elif d.get("source") == "containerDisk":
                items.append("CD-ROM %s from a container image" % d["name"])
        return ("finding", ", ".join(items)) if items else ("pass", "")
    return evaluate("WIN-LEFTOVER-DEVICES", "info", vms, check)


WINDOWS_RULES = [
    Rule("WIN-MEMORY-HOTPLUG-NO-DRIVER", "Windows VM open to memory hotplug without a guest driver", "warning",
         "Windows VMs",
         "With the LiveUpdate rollout strategy that Harvester sets, KubeVirt gives most VMs a maxGuest of four "
         "times their memory, and a memory change is applied live through virtio-mem; VMDP has no virtio-mem "
         "driver, so Windows does not see the memory. Critical when memory was already hot-added, warning when "
         "a change is pending, info when hotplug is merely possible.",
         "Resize Windows VMs with a restart; optionally set maxGuest equal to the guest memory so that no live "
         "memory change is attempted.",
         True, [KV_MEM_HOTPLUG, VMDP], check_fleet=_memory_hotplug),
    Rule("WIN-SQL-SOCKET-LIMIT", "Windows VM with more vCPU sockets than SQL Server Standard uses", "warning",
         "Windows VMs",
         "SQL Server Standard edition uses at most 4 sockets (or 24 cores); vCPUs beyond 4 sockets are ignored. "
         "CPU hotplug adds sockets, so a VM sized by hotplug grows in sockets. Info above one socket.",
         "Give the VM one socket and more cores (spec.template.spec.domain.cpu) and restart it.",
         True, [MS_SQL_LIMITS, KV_CPU_HOTPLUG], check_fleet=_sql_sockets),
    Rule("WIN-SQL-64LP-NUMA", "Windows VM above 64 vCPU in a single NUMA node", "critical", "Windows VMs",
         "Without NUMA passthrough the guest sees one NUMA node; SQL Server 2022 from CU11 refuses to start with "
         "more than 64 logical processors in one NUMA node. Rare, but blocking.",
         "Enable guestMappingPassthrough NUMA (requires dedicated CPU placement and hugepages) or reduce the vCPU "
         "count to 64.",
         True, [KV_NUMA, MS_SQL_LIMITS], check_fleet=_sql_64lp),
    Rule("WIN-TPM-NOT-PERSISTENT", "Windows Server 2022 / 11 or later without persistent TPM or Secure Boot", "info",
         "Windows VMs (Server 2022, Windows 11 and later)",
         "Recent Windows expects UEFI Secure Boot and a TPM. Harvester offers only a non-persistent vTPM: its "
         "content is lost at each restart, so BitLocker or other keys sealed in it cannot be used. Advisory.",
         "Use EFI with Secure Boot for new Windows VMs; do not rely on the vTPM for BitLocker or key storage.",
         True, [MS_WIN_REQ, KV_HW, SUSE_WIN], check_fleet=_tpm),
    Rule("WIN-LEFTOVER-DEVICES", "Windows VM with leftover installation devices", "info", "Windows VMs",
         "A USB tablet keeps a USB controller polling, an installation ISO left in a CD-ROM keeps a volume "
         "attached, and a VMDP container disk CD-ROM is only needed during installation. Low impact, partly "
         "speculative.",
         "Remove the CD-ROMs once the guest is installed; keep the tablet only if the console mouse needs it.",
         True, [KV_HW, SUSE_WIN], check_fleet=_leftovers),
]
