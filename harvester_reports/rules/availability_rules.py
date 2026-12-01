"""0.4.0 migration and availability rules."""
from collections import defaultdict

from harvester_reports.rules.base import Finding, Rule
from harvester_reports.rules.common import KV_HW, KV_MIG, counts, evaluate, parse_json, vm_nodes

KV_MAINT = "https://kubevirt.io/user-guide/cluster_admin/node_maintenance/"
KV_AFFINITY = "https://kubevirt.io/user-guide/compute/node_assignment/"
KV_MIG_POLICY = "https://kubevirt.io/user-guide/cluster_admin/migration_policies/"
KV_UPDATES = "https://kubevirt.io/user-guide/cluster_admin/updating_and_deletion/"
KV_ROLLOUT = "https://kubevirt.io/user-guide/user_workloads/vm_rollout_strategies/"
KV_LIFECYCLE = "https://kubevirt.io/user-guide/user_workloads/lifecycle/"
HV_MAINT = "https://docs.harvesterhci.io/v1.8/host/"
HV_UPGRADE = "https://docs.harvesterhci.io/v1.8/upgrade/index"
HV_TSX = "https://github.com/harvester/harvester/issues/11784"
HV_8212 = "https://github.com/harvester/harvester/issues/8212"

HOST_MODELS = ("host-model", "host-passthrough")
HOST_MODEL_LABEL = "host-model-cpu.node.kubevirt.io/"
CPU_MODEL_LABEL = "cpu-model.node.kubevirt.io/"
CPU_FEATURE_LABEL = "cpu-feature.node.kubevirt.io/"
ERROR_STATUSES = ("CrashLoopBackOff", "ErrorUnschedulable", "ErrImagePull", "ImagePullBackOff",
                  "ErrorPvcNotFound", "DataVolumeError", "Unknown")
NO_EVICTION = ("None", "External")


def _not_migratable(vms, cluster, cfg):
    def check(vm):
        if not vm.running:
            return ("pass", "")
        if vm.live_migratable is None:
            return ("na", "LiveMigratable condition unknown")
        if vm.live_migratable:
            return ("pass", "")
        return ("finding", vm.not_migratable_reason or "LiveMigratable=False")
    return evaluate("VM-NOT-MIGRATABLE", "critical", vms, check)


def _expr_match(expr, node):
    labels = node.get("labels") or {}
    key, op, values = expr.get("key", ""), expr.get("operator", ""), expr.get("values") or []
    if expr.get("field"):
        value, present = (node["name"], True) if key == "metadata.name" else (None, False)
    else:
        value, present = labels.get(key), key in labels
    if op == "In":
        return present and value in values
    if op == "NotIn":
        return not present or value not in values
    if op == "Exists":
        return present
    if op == "DoesNotExist":
        return not present
    if op in ("Gt", "Lt") and present and values:
        try:
            a, b = int(value), int(values[0])
        except (TypeError, ValueError):
            return False
        return a > b if op == "Gt" else a < b
    return False


def node_accepts(node, selector, terms):
    """Kubernetes scheduling semantics: every nodeSelector pair, and at least one of the required
    nodeSelectorTerms (each an AND of its expressions); no term means no constraint."""
    labels = node.get("labels") or {}
    if any(labels.get(k) != v for k, v in (selector or {}).items()):
        return False
    return not terms or any(all(_expr_match(e, node) for e in term) for term in terms)


def _migration_targets(vms, cluster, cfg):
    if not cluster.nodes or not any(n.get("labels") for n in cluster.nodes):
        return [], counts(n=len(vms) or 1)
    single = len(cluster.nodes) < 2
    candidates = vm_nodes(cluster)

    def check(vm):
        if not vm.running or single:
            return ("pass", "single-node cluster" if single else "")
        if vm.launcher_node_selector is None:
            return ("na", "virt-launcher pod not read")
        targets = [n["name"] for n in candidates if n["name"] != vm.node
                   and node_accepts(n, vm.launcher_node_selector, vm.launcher_affinity or [])]
        if len(targets) >= 2:
            return ("pass", "")
        pins = sorted(k for k in vm.launcher_node_selector
                      if not k.startswith((CPU_FEATURE_LABEL, "kubevirt.io/schedulable", "kubernetes.io/arch",
                                           "machine-type.node.kubevirt.io/")))
        hint = (" (constraints: %s)" % ", ".join(pins)) if pins else ""
        if not targets:
            return ("finding", "no other node can host it%s" % hint, "critical")
        return ("finding", "only one other node can host it: %s%s" % (targets[0], hint), "warning")
    return evaluate("VM-MIGRATION-TARGETS", "critical", vms, check)


def _cpu_inventory(nodes):
    host_models = {n["name"]: sorted(k[len(HOST_MODEL_LABEL):] for k in (n.get("labels") or {}) if k.startswith(HOST_MODEL_LABEL))
                   for n in nodes}
    features = {n["name"]: frozenset(k[len(CPU_FEATURE_LABEL):] for k, v in (n.get("labels") or {}).items()
                                     if k.startswith(CPU_FEATURE_LABEL) and v == "true")
                for n in nodes}
    return host_models, features


def _cpu_model(vms, cluster, cfg):
    nodes = [n for n in vm_nodes(cluster)
             if any(k.startswith((HOST_MODEL_LABEL, CPU_MODEL_LABEL)) for k in n.get("labels") or {})]
    host_models, features = _cpu_inventory(nodes)
    distinct_models = sorted({m for ms in host_models.values() for m in ms})
    feature_sets = list(features.values()) if any(features.values()) else []
    feature_diff = sorted(set().union(*feature_sets) - frozenset.intersection(*feature_sets)) if len(feature_sets) > 1 else []
    homogeneous = bool(nodes) and len(distinct_models) <= 1 and not feature_diff

    def check(vm):
        model = vm.cpu_model
        if not model:
            if cluster.default_cpu_model is None:
                return ("na", "CPU model unknown (KubeVirt configuration not read)")
            model = cluster.default_cpu_model or "host-model"
        if model in HOST_MODELS:
            if len(distinct_models) > 1:
                return ("finding", "%s on nodes with different host CPU models: %s" % (model, ", ".join(distinct_models)),
                        "critical")
            if feature_diff:
                return ("finding", "%s on nodes whose CPU features differ: %s" % (model, ", ".join(feature_diff[:8])),
                        "critical")
            if model == "host-model" and homogeneous:
                return ("finding", "%s: migration only to nodes with the same CPU (homogeneous cluster today; "
                        "consider a named model before adding a different host)" % model, "info")
            return ("finding", "%s: migration only to nodes with the same CPU" % model)
        if not nodes:
            return ("na", "no CPU model labels on the nodes")
        missing = sorted(n["name"] for n in nodes if (n.get("labels") or {}).get(CPU_MODEL_LABEL + model) != "true")
        if missing:
            return ("finding", "CPU model %s not supported on: %s" % (model, ", ".join(missing)), "critical")
        return ("pass", "")
    return evaluate("CPU-MODEL-NOT-PORTABLE", "warning", vms, check)


def _eviction(vms, cluster, cfg):
    def check(vm):
        value, origin = vm.eviction_strategy, "VM"
        if not value:
            if cluster.default_eviction_strategy is None:
                return ("na", "KubeVirt configuration not read")
            value, origin = cluster.default_eviction_strategy or "None", "cluster default"
        if value in NO_EVICTION:
            return ("finding", "evictionStrategy %s (%s): the VM is shut down during node maintenance" % (value, origin))
        return ("pass", "")
    return evaluate("EVICTION-STRATEGY-NONE", "warning", vms, check)


def _n1_headroom(vms, cluster, cfg):
    nodes = vm_nodes(cluster)
    if not cluster.nodes or not cluster.vmi_read:
        return [], counts(n=1)
    if len(nodes) < 2:
        return [], counts(p=1)
    if any(n.get("alloc_memory_gib") is None or n.get("alloc_cpu") is None for n in nodes):
        return [], counts(n=1)
    mem, cpu = defaultdict(float), defaultdict(float)
    for vm in vms:
        if vm.running and vm.node:
            mem[vm.node] += vm.memory_gib
            cpu[vm.node] += vm.cpu_request if vm.cpu_request is not None else vm.vcpu
    busiest = max(nodes, key=lambda n: (mem[n["name"]], cpu[n["name"]]))
    others = [n for n in nodes if n is not busiest]
    free_mem = sum(max(n["alloc_memory_gib"] - mem[n["name"]], 0) for n in others)
    free_cpu = sum(max(n["alloc_cpu"] - cpu[n["name"]], 0) for n in others)
    short = []
    if mem[busiest["name"]] > free_mem:
        short.append("memory %.0f GiB of VMs, %.0f GiB free on the other nodes" % (mem[busiest["name"]], free_mem))
    if cpu[busiest["name"]] > free_cpu:
        short.append("CPU requests %.1f, %.1f free on the other nodes" % (cpu[busiest["name"]], free_cpu))
    if not short:
        return [], counts(p=1)
    return [Finding("CLUSTER-N1-HEADROOM", "warning", busiest["name"],
                    "if this node fails: " + "; ".join(short))], counts(f=1)


def _paused_or_error(vms, cluster, cfg):
    def check(vm):
        if vm.paused_reason and vm.paused_reason != "PausedUser":
            return ("finding", "paused: %s" % vm.paused_reason)
        if vm.printable_status in ERROR_STATUSES:
            return ("finding", vm.printable_status)
        if not vm.printable_status:
            return ("na", "VM status unknown")
        return ("pass", "")
    return evaluate("VMI-PAUSED-OR-ERROR", "critical", vms, check)


def _failure_history(vms, cluster, cfg):
    def check(vm):
        if vm.failed_migrations is None and not vm.last_migration_failure:
            return ("na", "migrations not collected")
        parts = []
        if vm.failed_migrations:
            parts.append("%d failed migration(s) kept by KubeVirt" % vm.failed_migrations)
        if vm.last_migration_failure:
            parts.append("last failure: %s" % vm.last_migration_failure)
        return ("finding", "; ".join(parts)) if parts else ("pass", "")
    return evaluate("MIGRATION-FAILURE-HISTORY", "warning", vms, check)


def _upgrade_policy(vms, cluster, cfg):
    if not cluster.settings_read:
        return [], counts(n=1)
    raw = cluster.harvester_settings.get("upgrade-config", "")
    conf = parse_json(raw) if raw else {}
    if not isinstance(conf, dict):
        return [], counts(n=1)
    notes, severity = [], "info"
    if not conf.get("restoreVM", False):
        stuck = [vm for vm in vms if vm.running and vm.live_migratable is False]
        notes.append("restoreVM is false: VMs stopped by the upgrade are not restarted")
        if stuck:
            severity = "warning"
            notes.append("%d running VM(s) cannot live migrate and will be stopped" % len(stuck))
    if conf.get("shutdownVMOnMigrationFailure"):
        notes.append("shutdownVMOnMigrationFailure is true: a VM whose migration fails is stopped")
    if not notes:
        return [], counts(p=1)
    return [Finding("UPGRADE-MIGRATION-FAILURE-POLICY", severity, "settings/upgrade-config", "; ".join(notes))], counts(f=1)


def _outdated_launcher(vms, cluster, cfg):
    def check(vm):
        if not vm.running:
            return ("pass", "")
        if vm.outdated_launcher is None:
            return ("na", "VM instance not read")
        return ("finding", "runs an outdated virt-launcher (QEMU/libvirt) image") if vm.outdated_launcher else ("pass", "")
    return evaluate("VMI-OUTDATED-LAUNCHER", "warning", vms, check)


def _restart_required(vms, cluster, cfg):
    return evaluate("VM-RESTART-REQUIRED", "info", vms,
                    lambda vm: ("finding", "RestartRequired=True: spec changes wait for a restart")
                    if vm.restart_required else ("pass", ""))


AVAILABILITY_RULES = [
    Rule("VM-NOT-MIGRATABLE", "Running VM that cannot live migrate", "critical", "running VMs",
         "KubeVirt reports LiveMigratable=False (RWO or single-replica disks, host devices, some interfaces, CPU "
         "mode, TSC, Hyper-V passthrough, persistent reservations): node maintenance and upgrades cannot move the "
         "VM, they shut it down or block.",
         "Fix the reason given in the detail (shared RWX storage, remove the host device or passthrough setting), "
         "usually with a VM restart.",
         True, [KV_MIG, HV_MAINT], check_fleet=_not_migratable),
    Rule("VM-MIGRATION-TARGETS", "Running VM with fewer than two migration targets", "critical", "running VMs",
         "The virt-launcher pod's nodeSelector and required node affinity (pins, cluster network, CPU model and "
         "feature labels, TSC frequency, CPU manager) leave no other Ready schedulable node (critical) or only "
         "one (warning): maintenance or a node failure cannot move the VM.",
         "Remove node pins, extend the VM's cluster network (VLAN config) to more nodes, use a CPU model that "
         "every node supports.",
         True, [KV_AFFINITY, KV_MIG], check_fleet=_migration_targets),
    Rule("CPU-MODEL-NOT-PORTABLE", "CPU model that limits live migration", "warning", "all VMs",
         "host-model (the KubeVirt default when no cpuModel is set) and host-passthrough tie the VM to nodes with "
         "the same CPU; on a homogeneous cluster (every Ready node reports the same host-model and CPU feature "
         "labels) the implicit host-model is only advisory (info: a different host added later would need a named "
         "model instead), but host-passthrough stays a warning even there. It becomes critical when the nodes "
         "report different host models or CPU features, or when a named model is missing on some nodes (for "
         "example after a microcode update hides TSX).",
         "Set a named CPU model supported by every node (cluster-wide in the KubeVirt cpuModel, or per VM in "
         "spec.template.spec.domain.cpu.model) and restart the VM; test the model on a pilot VM first.",
         True, [KV_HW, HV_TSX], check_fleet=_cpu_model),
    Rule("EVICTION-STRATEGY-NONE", "VM shut down instead of migrated during node maintenance", "warning", "all VMs",
         "Without an evictionStrategy (KubeVirt's cluster default is None) or with None/External, draining a node "
         "for maintenance or an upgrade shuts the VM down instead of migrating it.",
         "Set spec.template.spec.evictionStrategy: LiveMigrateIfPossible (or LiveMigrate); it applies at the next "
         "start of the VM.",
         True, [KV_MAINT, KV_MIG], check_fleet=_eviction),
    Rule("CLUSTER-N1-HEADROOM", "Not enough room to absorb the loss of the busiest node", "warning", "cluster",
         "If the node carrying the most VM memory fails or enters maintenance, its VMs must fit in the free "
         "allocatable memory and CPU of the other nodes; otherwise some stay down or cannot be evacuated.",
         "Add capacity, rebalance, or stagger maintenance so that the busiest node's VMs fit elsewhere.",
         False, [HV_MAINT], check_fleet=_n1_headroom),
    Rule("VMI-PAUSED-OR-ERROR", "VM paused on I/O error or in an error state", "critical", "all VMs",
         "A VM paused by an I/O error (storage path lost) or stuck in CrashLoopBackOff, ErrorUnschedulable, "
         "DataVolumeError and similar is down or degraded now.",
         "Investigate the storage path or scheduling reason (events of the VM and its launcher pod), then resume "
         "or restart the VM.",
         False, [KV_LIFECYCLE, KV_HW], check_fleet=_paused_or_error),
    Rule("MIGRATION-FAILURE-HISTORY", "VM with failed live migrations", "warning", "all VMs",
         "KubeVirt keeps the last migration objects of each VM; failed ones show a VM that does not converge or "
         "hits a blocker, and will fail again during maintenance or an upgrade.",
         "Read the failure reason; for large busy VMs apply a MigrationPolicy (auto-converge, bandwidth, "
         "completion timeout) and cross-check with the MIGRATION-* rules.",
         False, [KV_MIG_POLICY, KV_MIG], check_fleet=_failure_history),
    Rule("UPGRADE-MIGRATION-FAILURE-POLICY", "Upgrade policy for VMs that cannot be migrated", "info", "cluster",
         "During an upgrade Harvester stops VMs that cannot be live migrated or whose evacuation migration fails; "
         "with restoreVM false (the default) they are not restarted afterwards. Warning when running VMs are "
         "already known not to be migratable.",
         "Decide explicitly: set restoreVM in the upgrade-config setting, fix the non-migratable VMs, or plan "
         "their shutdown with their owners before the upgrade.",
         False, [HV_UPGRADE, HV_8212], check_fleet=_upgrade_policy),
    Rule("VMI-OUTDATED-LAUNCHER", "VM still running an outdated virt-launcher image", "warning", "running VMs",
         "After a KubeVirt update the VM keeps its old QEMU and libvirt until it is migrated or restarted, "
         "missing the fixes of the new version.",
         "Live migrate the VM (or restart it) to move it to the current launcher image.",
         False, [KV_UPDATES], check_fleet=_outdated_launcher),
    Rule("VM-RESTART-REQUIRED", "VM spec changes waiting for a restart", "info", "all VMs",
         "KubeVirt sets RestartRequired when a change cannot be applied live: the running VM does not have the "
         "configuration its spec shows, including fixes applied for other rules.",
         "Restart the VM in a maintenance window.",
         True, [KV_ROLLOUT], check_fleet=_restart_required),
]
