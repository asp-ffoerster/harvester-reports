"""Reference URLs and small helpers shared by vm_rules and fleet_rules."""

SUSE_WIN = "https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html"
KV_HW = "https://kubevirt.io/user-guide/compute/virtual_hardware/"
KV_MIG = "https://kubevirt.io/user-guide/compute/live_migration/"
HV_MIG_NET = "https://docs.harvesterhci.io/v1.8/advanced/vm-migration-network"


def windows_scope(vm):
    """None when the VM is Windows (the rule applies); else the (status, detail) tuple for a VM
    out of scope: "na" when the OS family is unknown, "pass" for a confirmed non-Windows VM."""
    if vm.os_family == "unknown":
        return ("na", "OS unknown")
    return None if vm.os_family == "windows" else ("pass", "")
