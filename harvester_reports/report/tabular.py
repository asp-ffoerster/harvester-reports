import csv
import dataclasses
import json
import os

VM_COLUMNS = ["namespace", "name", "os_family", "os_name", "running", "node", "vcpu", "memory_gib", "cpu_model",
              "dedicated_cpu", "hyperv_count", "timers", "nic_models", "multiqueue", "disk_buses", "cpu_limit",
              "cpu_request", "qos_class", "machine_type", "firmware", "agent_connected", "drivers",
              "vmware_origin", "is_dc"]


def vm_row(vm) -> dict:
    return {
        "namespace": vm.namespace, "name": vm.name, "os_family": vm.os_family, "os_name": vm.os_name,
        "running": vm.running, "node": vm.node, "vcpu": vm.vcpu, "memory_gib": round(vm.memory_gib, 2),
        "cpu_model": vm.cpu_model, "dedicated_cpu": vm.dedicated_cpu, "hyperv_count": len(vm.hyperv),
        "timers": " ".join(sorted(vm.timers)), "nic_models": " ".join(n["model"] for n in vm.nics),
        "multiqueue": vm.multiqueue,
        "disk_buses": " ".join(d["bus"] for d in vm.disks if d["kind"] != "cdrom"),
        "cpu_limit": "" if vm.cpu_limit is None else vm.cpu_limit,
        "cpu_request": "" if vm.cpu_request is None else vm.cpu_request,
        "qos_class": vm.qos_class, "machine_type": vm.machine_type, "firmware": vm.firmware,
        "agent_connected": "" if vm.agent_connected is None else vm.agent_connected,
        "drivers": "; ".join("%s %s" % (d["name"], d["version"]) for d in vm.drivers),
        "vmware_origin": vm.vmware_origin, "is_dc": vm.is_dc,
    }


FORMULA_PREFIXES = ("=", "+", "-", "@")


def _csv_safe(value):
    """Prefix a cell that a spreadsheet would interpret as a formula with a quote."""
    text = str(value)
    return "'" + text if text[:1] in FORMULA_PREFIXES else value


def write_csv(out_dir, vms, findings) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "vms.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=VM_COLUMNS)
        w.writeheader()
        for vm in vms:
            w.writerow({k: _csv_safe(v) for k, v in vm_row(vm).items()})
    with open(os.path.join(out_dir, "findings.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["rule_id", "severity", "target", "detail"])
        for f in findings:
            w.writerow([f.rule_id, f.severity, _csv_safe(f.target), _csv_safe(f.detail)])


def write_json(out_dir, meta, vms, cluster, findings, counts) -> None:
    os.makedirs(out_dir, exist_ok=True)

    def plain(obj):
        d = dataclasses.asdict(obj)
        return {k: (sorted(v) if isinstance(v, set) else v) for k, v in d.items()}

    doc = {"meta": meta, "cluster": plain(cluster), "vms": [plain(v) for v in vms],
           "findings": [dataclasses.asdict(f) for f in findings], "counts": counts}
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, default=str)
