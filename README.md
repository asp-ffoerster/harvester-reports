# harvester-reports

`harvester-reports` is a read-only command-line tool that audits the virtual machines of a
Harvester or SUSE Virtualization cluster against a set of documented hardware and tuning rules
(emulated NIC or disk, missing Windows Hyper-V enlightenments, undersized domain controllers,
outdated or mixed guest drivers, network and migration settings) and writes the result as a
self-contained HTML report, plus JSON and CSV files for scripting.

![Report summary: cluster header, KPI counts and the first findings by rule](docs/images/report-summary.png)

![One expanded critical finding with its rationale, fix and affected VMs](docs/images/report-finding.png)

![Virtual machine table with hardware, OS and driver columns](docs/images/report-vms.png)

See [QUICKSTART.md](QUICKSTART.md) for a five-step walkthrough.

## What it does, and what it never does

It reads a cluster through `kubectl` (live mode) or an offline Harvester support bundle
(`--bundle` mode), normalises the virtual machines it finds, runs the rules below against them,
and writes the report. Optional inputs (a guest driver CSV, a Prometheus URL) add a few more
rules; everything else works without them.

It never changes anything on the cluster, never runs a command inside a guest, and never reads
secrets or configmaps. In live mode every call made to the cluster is a `kubectl get`; any other
verb is refused by the code before it reaches `kubectl` (see `harvester_reports/sources/live.py`
and the read-only `ClusterRole` in `examples/rbac-readonly.yaml`).

## Requirements

Live mode needs only **Python 3.9+** and **`kubectl`** in `PATH`, nothing to install with pip.

**PyYAML** is only needed for `--bundle` (to parse the support bundle's YAML files) and
`--config` (to parse a YAML threshold override file). It is imported lazily: if it is missing and
one of these options is used, the tool stops with a clear message instead of a traceback.

Two ways to run it:

- Download the single-file `harvester-reports.pyz` and run `python3 harvester-reports.pyz audit ...`.
  It is built from this repository with the standard library `zipapp` module
  (`scripts/build-pyz.sh`); it carries no third-party dependency.
- Clone the repository and `pip install .` to get the `harvester-reports` command (this installs
  PyYAML as well, so `--bundle` and `--config` work out of the box).

## Live audit

```bash
kubectl apply -f examples/rbac-readonly.yaml

TOKEN=$(kubectl create token harvester-reports -n default --duration=24h)
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --raw --minify --flatten \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt

kubectl --kubeconfig ./audit.yaml config set-cluster cluster \
  --server="$SERVER" --certificate-authority=./ca.crt --embed-certs=true
kubectl --kubeconfig ./audit.yaml config set-credentials harvester-reports --token="$TOKEN"
kubectl --kubeconfig ./audit.yaml config set-context audit --cluster=cluster --user=harvester-reports
kubectl --kubeconfig ./audit.yaml config use-context audit

harvester-reports audit --kubeconfig ./audit.yaml --cluster-name prod --out report-prod
```

`examples/rbac-readonly.yaml` grants `get`/`list` on VMs, VM instances, the `KubeVirt` object,
nodes, network attachment definitions and Harvester settings; plus `get` on the guest OS info
subresource. Nothing else, and no verb other than `get`/`list`.

Add `--context NAME` to pick a context other than the kubeconfig's current one, and `--no-guest`
to skip the guest OS info subresource call (one extra request per running VM; faster on a large
fleet, at the cost of the guest OS name when the VMI status does not already carry it).

## Bundle audit

```bash
harvester-reports audit --bundle supportbundle_xxx.zip --cluster-name prod --out report-prod
```

A support bundle is a point-in-time snapshot of the VM instance status, so the guest OS name and
the guest agent connection state (as last reported by the agent) are available. It has no live
guest agent connection and no live metrics, so only the rules that need those (CPU throttling,
vCPU delay, RX drops) are reported as "not evaluable" instead of pass or finding.

## Optional inputs

- `--drivers-csv FILE`: a CSV with columns `namespace,vm,driver_name,driver_version`
  (see `examples/drivers.csv`). It can come from any existing guest inventory; it feeds the
  driver mix and outdated driver rules.
- `--prometheus URL --prometheus-token-file FILE --window 24h`: reads CPU throttling, vCPU delay
  and RX drop counters from the Prometheus of Rancher Monitoring, as instant queries whose rate or
  increase is computed over the given window, with a bearer token read from `FILE`. Read-only
  queries only.
- `--config FILE`: overrides default thresholds (domain controller name patterns and minimum
  sizing, large VM thresholds, latest known VMDP driver versions, metric warning thresholds); see
  `examples/config.yaml` and the `DEFAULTS` dictionary in `harvester_reports/config.py` for every
  key.

## Reading the report

Each rule is evaluated against every VM (or once against the whole fleet) and lands in one of
three states: **pass** (compliant, including when a VM is out of the rule's scope), **finding**
(not compliant), or **not evaluable** (the data needed to check it is missing). Findings carry a
severity, **critical**, **warning**, or **info**, and each rule states whether applying the fix
needs a guest or VM restart.

| ID | Title | Severity | Reference |
|----|-------|----------|-----------|
| `AGENT-MISSING` | Guest agent not connected | warning | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/) |
| `CPU-LIMIT-EQ-VCPU` | CPU limit equal to the vCPU count | info | [link](https://kubevirt.io/user-guide/compute/dedicated_cpu_resources/) |
| `DC-ANTIAFFINITY` | Domain controller pair without anti-affinity | warning | [link](https://kubevirt.io/user-guide/compute/node_assignment/) |
| `DC-SIZING` | Undersized domain controller | warning | [link](https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html) |
| `DRIVER-MIX` | Mixed guest driver versions | info | [link](https://github.com/SUSE/vmdp/releases) |
| `DRIVER-OUTDATED` | Guest driver older than the latest known release | info | [link](https://github.com/SUSE/vmdp/releases) |
| `HW-EMULATED-DISK` | Emulated disk bus | critical | [link](https://kubevirt.io/user-guide/compute/virtual_hardware/) |
| `HW-EMULATED-NIC` | Emulated network card | critical | [link](https://kubevirt.io/user-guide/network/interfaces_and_networks/) |
| `LARGE-VM-PLACEMENT` | Large VM without dedicated CPU placement | info | [link](https://kubevirt.io/user-guide/compute/dedicated_cpu_resources/) |
| `MET-CPU-THROTTLE` | Compute container CPU throttling (measured) | warning | |
| `MET-RX-DROPS` | Packets dropped towards the guest (measured) | info | |
| `MET-VCPU-DELAY` | vCPU waiting for host CPU (measured) | warning | |
| `MIGRATION-BANDWIDTH` | Migration bandwidth not set | info | [link](https://github.com/harvester/harvester/issues/10482) |
| `NAD-CONTAINER-IF` | Bridge network without disableContainerInterface | warning | [link](https://github.com/harvester/harvester/issues/10653) |
| `NET-SINGLE-QUEUE` | Single network queue on a multi-vCPU VM | info | [link](https://kubevirt.io/user-guide/network/interfaces_and_networks/) |
| `NODE-OVERCOMMIT` | Host overcommit above thresholds | info | |
| `WIN-HYPERV` | Windows without the recommended Hyper-V enlightenments | warning | [link](https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html) |
| `WIN-TIMERS` | Windows clock timers not as recommended | warning | [link](https://documentation.suse.com/en-us/cloudnative/virtualization/v1.8/en/virtual-machines/create-windows-vm.html) |

This table is generated from `all_rules()` in `harvester_reports/rules/base.py`; the HTML report
shows the same rules with their full rationale and fix text.

## Versions and releases

`harvester-reports` follows [Semantic Versioning](https://semver.org/): MAJOR for incompatible
CLI or output format changes (CSV columns, JSON keys), MINOR for new rules or options, PATCH for
fixes. `harvester-reports --version` prints the running version, which also appears in every
report's header and in `report.json` `meta.version`.

See [CHANGELOG.md](CHANGELOG.md) for what changed in each release. Each tagged release (`vX.Y.Z`)
has its `dist/harvester-reports.pyz` attached as a GitHub release asset; `scripts/release.sh`
builds it from a clean, tested checkout.

## License

Apache-2.0, see [LICENSE](LICENSE).
