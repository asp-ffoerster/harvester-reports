"""0.4.0 Windows and SQL Server rules."""
from harvester_reports.rules.base import Rule
from harvester_reports.rules.common import KV_HW, SUSE_WIN, evaluate, windows_scope
from harvester_reports.rules.fleet_rules import _vbs_default_windows

KV_MEM_HOTPLUG = "https://kubevirt.io/user-guide/compute/memory_hotplug/"
KV_CPU_HOTPLUG = "https://kubevirt.io/user-guide/compute/cpu_hotplug/"
KV_NUMA = "https://kubevirt.io/user-guide/compute/numa/"
VMDP = "https://github.com/SUSE/vmdp/releases"
MS_SQL_LIMITS = "https://learn.microsoft.com/en-us/sql/sql-server/compute-capacity-limits-by-edition-of-sql-server"
MS_WIN_REQ = "https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements"

EPS_GIB = 1 / 64  # 16 MiB: units in the VMI status mix decimal and binary suffixes
SQL_STANDARD_SOCKETS = 4
SQL_MAX_LP_PER_NUMA = 64


def _memory_hotplug(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        boot, cur, top = vm.memory_at_boot_gib, vm.memory_current_gib, vm.memory_max_guest_gib
        if boot is not None and cur is not None and cur > boot + EPS_GIB:
            return ("finding", "memory hot-added: %g GiB at boot, %g GiB now (no VMDP virtio-mem driver)" % (boot, cur),
                    "critical")
        if vm.hot_memory_change:
            return ("finding", "HotMemoryChange condition reported: the guest has no VMDP virtio-mem driver for it",
                    "critical")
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


def _tpm(vms, cluster, cfg):
    def check(vm):
        out = windows_scope(vm)
        if out:
            return out
        # same detection as WIN-VBS-NESTED: build number wins, else the name/version (Windows 11 / Server 2025)
        recent = _vbs_default_windows(vm)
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
        items = []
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
         "driver, so Windows does not see the memory. Critical when memory was actually hot-added (guestCurrent "
         "above guestAtBoot) or a HotMemoryChange condition is reported. Merely being open to hotplug (maxGuest "
         "above guest memory) is not reported: it is true for almost every VM under the LiveUpdate rollout.",
         "Resize Windows VMs with a restart; set maxGuest equal to the guest memory (maxGuest = guest) so that no "
         "live memory change can be attempted at all.",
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
    Rule("WIN-TPM-NOT-PERSISTENT", "Windows 11 / Server 2025 or later without persistent TPM or Secure Boot", "info",
         "Windows VMs (Windows 11, Server 2025 and later)",
         "Windows 11 and Server 2025 expect UEFI Secure Boot and a TPM. Harvester offers only a non-persistent "
         "vTPM: its content is lost at each restart, so BitLocker or other keys sealed in it cannot be used. "
         "Advisory. Older Windows (including Server 2022) is out of scope, and not evaluable when the guest build "
         "is unknown.",
         "Use EFI with Secure Boot for new Windows VMs; do not rely on the vTPM for BitLocker or key storage.",
         True, [MS_WIN_REQ, KV_HW, SUSE_WIN], check_fleet=_tpm),
    Rule("WIN-LEFTOVER-DEVICES", "Windows VM with leftover installation devices", "info", "Windows VMs",
         "An installation ISO left in a CD-ROM keeps a volume attached, and a VMDP container disk CD-ROM is only "
         "needed during installation. Low impact. The default USB tablet input device is not flagged: Harvester "
         "adds it to every VM.",
         "Remove the CD-ROMs once the guest is installed.",
         True, [KV_HW, SUSE_WIN], check_fleet=_leftovers),
]
