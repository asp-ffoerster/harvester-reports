# harvester-reports: VM hardware and performance audit, design

Date: 2026-11-27. Status: draft for review.

## Goal

Give the operators of SUSE Virtualization (Harvester) clusters a read-only report of the virtual hardware allocated to every VM, and an audit of every setting that matters for VM performance and stability, with the recommended correction for each finding. The first user is an MSP running about 200 Windows VMs migrated from VMware, where several incidents were traced back to VM configuration (emulated devices left after migration, undersized domain controllers, mixed guest driver versions, missing Windows tuning).

Success criteria:

- One command produces a report for a cluster, either live (kubeconfig) or offline (support bundle), with the same findings for the same data.
- Every finding states why it matters, how to fix it (YAML snippet), whether a VM restart is needed, and its source (SUSE or KubeVirt documentation, known issue).
- Missing data is reported as "not evaluable", never as compliant.
- The tool never modifies anything and never collects secrets.

## Non-goals (v1)

- Changing VM definitions (no remediation mode).
- Running commands inside guests (no guest-exec): only what the QEMU guest agent already exposes through KubeVirt.
- Running as an in-cluster Job or operator.
- Clusters other than Harvester / SUSE Virtualization 1.7 and later.

## Approach

Python 3 package, no service to install:

- Live source: `kubectl get ... -o json` in a subprocess, read-only, with the user's kubeconfig and context.
- Bundle source: YAML files of a Harvester support bundle (PyYAML).
- Optional metrics: Prometheus HTTP API of Rancher Monitoring (URL and token supplied by the user).
- Dependencies kept minimal: Python 3.9+ and `kubectl` for live mode; PyYAML only for bundle mode and YAML configuration. Distributed as a single-file zipapp (`harvester-reports.pyz`) as well as a regular package.

Alternatives considered: the official Kubernetes Python client (heavier dependency, no help for bundles) and a Go kubectl plugin (single binary, but slower to evolve the rules). Rejected for v1.

## Architecture

Four layers, each testable on its own:

1. **Sources** (`harvester_reports/sources/`): `live.py` and `bundle.py` implement one interface returning raw objects per kind (VirtualMachine, VirtualMachineInstance, pods, NetworkAttachmentDefinition, PVC, StorageClass, nodes, Harvester settings, add-ons, VirtualMachineInstanceMigration) plus guest agent data (`guestosinfo`, guest devices) when available. A source records what it could not read (kind, error) instead of failing.
2. **Model** (`model.py`): one normalised record per VM, merging the VM spec (what is allocated) and the VMI (what runs): vCPU topology, memory and guest memory limits, CPU model, dedicated CPU placement, NUMA, IOThreads, Hyper-V features and clock timers, NICs (model, network, multiqueue), disks (bus, storage class, size), balloon and memory hotplug, requests/limits and QoS class, machine type and firmware, eviction strategy, node, guest OS and agent version, guest drivers (name, version), origin hints (VMware MAC prefix, import annotations). Plus cluster-level facts: nodes (CPU, memory, overcommit), NADs, settings, add-ons.
3. **Rules** (`rules/`): a declarative list. Each rule has an id, severity (critical, warning, info), scope (all VMs, Windows, domain controllers, large VMs, cluster), a check function returning pass / finding / not evaluable, a rationale, the recommended fix (YAML or command), a restart flag and references.
4. **Report** (`report/`): self-contained HTML (one file, no external assets): summary per cluster, findings grouped by rule with the affected VMs, a filterable VM table; plus `vms.csv`, `findings.csv` and `report.json`.

CLI: `harvester-reports audit --kubeconfig ... [--context ...] | --bundle <dir|zip>  [--prometheus URL --prometheus-token-file F --window 24h] --out <dir>`.

## Initial rules

Each rule is backed by documentation or by an issue seen in production.

| Id | Scope | Check | Severity |
|---|---|---|---|
| HW-EMULATED-NIC | all | NIC model e1000, e1000e or rtl8139 | critical |
| HW-EMULATED-DISK | all | disk bus sata or ide (CD-ROMs excluded) | critical |
| WIN-HYPERV | Windows | Hyper-V enlightenments of the SUSE 1.8 "Recommended tuning" set missing | warning |
| WIN-TIMERS | Windows | recommended clock timers missing (hpet off, hyperv, pit delay, rtc catchup) | warning |
| NET-SINGLE-QUEUE | VMs with 4 vCPU or more | `networkInterfaceMultiqueue` not enabled on virtio NICs | info |
| CPU-LIMIT-EQ-VCPU | all | compute CPU limit equal to vCPU count (QEMU threads share the quota) | info |
| DC-SIZING | domain controllers (name pattern, configurable) | fewer than 4 vCPU or less than 8 GiB | warning |
| DC-ANTIAFFINITY | domain controller pairs | no pod anti-affinity between the members of a pair | warning |
| AGENT-MISSING | all running | no guest agent connected | warning |
| DRIVER-MIX | Windows fleet | more than one VMDP driver version per driver, or non-SUSE virtio drivers | info |
| DRIVER-OUTDATED | Windows | VMDP driver older than the latest known release (configurable list) | info |
| LARGE-VM-PLACEMENT | VMs with 16 vCPU or more, or 128 GiB or more | no dedicated CPU placement, or spans more than one host NUMA node | info |
| NAD-CONTAINER-IF | cluster | bridge NAD without `disableContainerInterface` (harvester/harvester#10653) | warning |
| MIGRATION-BANDWIDTH | cluster | `bandwidthPerMigration` unset or "0" (harvester/harvester#10482) | info |
| NODE-OVERCOMMIT | cluster | vCPU per host thread and guest memory per host memory above thresholds | info |

With Prometheus (window given by the user): CPU throttling of the `compute` container, vCPU delay (`kubevirt_vmi_vcpu_delay_seconds_total`), network receive drops, disk latency. These turn configuration findings into measured ones.

Thresholds and name patterns live in a small configuration file with defaults, so that an operator can adapt them without editing code.

## Error handling

- Missing permission or kind: recorded per source, shown in the report header; rules depending on it return "not evaluable".
- Unparseable object: skipped with a warning in the report, the run continues.
- No secret, ConfigMap or cloud-init content is read in live mode; bundle content of that kind is ignored.

## Testing

- Unit tests per rule on synthetic VM records (pass, finding, not evaluable).
- Model tests: VM and VMI merge, Windows detection, driver parsing.
- End-to-end test on a small anonymised synthetic bundle shipped in `tests/fixtures/` (no customer data in the repository, ever).
- Validation before the first delivery: validated on a lab cluster and on a real bundle kept outside the repository, compared with the manual survey already done.

## Delivery and publication

- Repository `harvester-reports`, staged on the private Gitea first, published on the public GitHub once validated.
- QUICKSTART (one page, five steps) and README for operators: prerequisites, read-only RBAC example, live and bundle examples, how to read the report.
- License: Apache-2.0 (as the Harvester projects).
- No customer names, hostnames or data in code, tests, examples or history.
