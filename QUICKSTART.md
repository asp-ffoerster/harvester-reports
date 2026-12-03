# Quickstart

Six steps to a first report. Steps 3 and 6 need an administrator kubeconfig of the cluster (to
create and remove a dedicated read-only account); the audit itself runs with that account.

## 1. Check the prerequisites

```bash
python3 --version        # 3.9 or newer
kubectl version --client # only needed for a live audit
```

PyYAML is only needed for `--bundle` and `--config` (see [README.md](README.md#requirements)).
On SLES 15 the system `python3` is 3.6, too old: install a newer one next to it
(`zypper install python311`, Python 3 module) and run the tool with `python3.11` (with an old
Python the tool stops with a message saying so).
The machine must reach the cluster API (`https://<cluster VIP>:6443`); otherwise audit a support
bundle (step 4d).

## 2. Download the tool

Download `harvester-reports-X.Y.Z.zip` from the release you want and unzip it: one folder with
the tool (`harvester-reports.pyz`, a single file, no installation), this guide, the RBAC and
configuration examples (`examples/`), the guest driver collector
(`scripts/collect-guest-drivers.ps1`) and `SHA256SUMS`. The commands below are run from that
folder.

```bash
unzip harvester-reports-X.Y.Z.zip && cd harvester-reports-X.Y.Z && sha256sum -c SHA256SUMS
```

The release also lists `harvester-reports.pyz` and the Python wheel on their own, for tools that
pin them. From a clone, `scripts/build-pyz.sh` writes `dist/harvester-reports.pyz`.

## 3. Create the read-only account and its kubeconfig

Run this with the administrator kubeconfig (`export KUBECONFIG=./admin.yaml`).
`examples/rbac-readonly.yaml` can be applied as-is (get and list only, no Secrets, no
ConfigMaps); only change the ServiceAccount namespace (`default`) if your policy requires another
one, and then use it everywhere below.

```bash
kubectl apply -f examples/rbac-readonly.yaml

TOKEN=$(kubectl create token harvester-reports -n default --duration=24h)
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
echo "$SERVER"   # must be the cluster API itself, e.g. https://<cluster VIP>:6443
kubectl config view --raw --minify \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > ca.crt

kubectl --kubeconfig ./audit.yaml config set-cluster cluster \
  --server="$SERVER" --certificate-authority=./ca.crt --embed-certs=true
kubectl --kubeconfig ./audit.yaml config set-credentials harvester-reports --token="$TOKEN"
kubectl --kubeconfig ./audit.yaml config set-context audit --cluster=cluster --user=harvester-reports
kubectl --kubeconfig ./audit.yaml config use-context audit
unset TOKEN; rm -f ca.crt; chmod 600 audit.yaml
```

If `SERVER` is a Rancher URL (`.../k8s/clusters/...`), the administrator kubeconfig goes
through the Rancher proxy, which authenticates Rancher users and may refuse the ServiceAccount
token. Use the cluster API instead: `SERVER=https://<cluster VIP>:6443`, with the CA found in
`/etc/rancher/rke2/rke2.yaml` on a control-plane node (`certificate-authority-data`).

Check the account before auditing (every line should say `yes`, the last one `no`):

```bash
for r in virtualmachines.kubevirt.io virtualmachineinstances.kubevirt.io nodes pods \
         persistentvolumeclaims storageclasses.storage.k8s.io settings.harvesterhci.io; do
  printf '%-40s %s\n' "$r" "$(kubectl --kubeconfig ./audit.yaml auth can-i list "$r" -A)"
done
kubectl --kubeconfig ./audit.yaml auth can-i get secrets -A   # no: the account reads no secret
```

After upgrading the tool, apply `examples/rbac-readonly.yaml` again: new versions may read new
kinds (0.4.0 added migrations, PVCs, StorageClasses, backups, VLAN configs, Longhorn and the
virt-launcher pods), and an older role answers `Forbidden` for them.

A missing permission does not stop the audit: the rules that need it are reported as "not
evaluable" and the report header lists what could not be read.

## 4. Run the audit

### 4a. Configuration audit

```bash
python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --cluster-name prod --out report-prod
```

### 4b. With the driver versions of the Windows guests (optional)

`--collect-guest-drivers` asks the guest agent of each running Windows VM for its driver list
(see [README.md](README.md#guest-drivers)). It needs exec in the namespaces of the VMs, on top of
the read-only role. `examples/rbac-guest-drivers.yaml` grants it in `default` only: **adapt it**
by creating the same RoleBinding in every namespace that has VMs (administrator kubeconfig):

```bash
kubectl apply -f examples/rbac-guest-drivers.yaml
kubectl get clusterrole harvester-reports-guest-drivers   # must exist before the loop
for ns in $(kubectl get vm -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | sort -u); do
  kubectl -n "$ns" create rolebinding harvester-reports-guest-drivers \
    --clusterrole=harvester-reports-guest-drivers --serviceaccount=default:harvester-reports \
    --dry-run=client -o yaml | kubectl apply -f -
done
kubectl --kubeconfig ./audit.yaml auth can-i create pods --subresource=exec -n <a VM namespace>   # yes

python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --collect-guest-drivers \
  --cluster-name prod --out report-prod
```

Without the binding the audit still runs: one warning per namespace without exec, no driver data
there.

If `auth can-i` answers `no - RBAC: clusterrole ... "harvester-reports-guest-drivers" not found`,
the RoleBindings exist but the role does not: run the `kubectl apply` above with the
administrator kubeconfig; the existing RoleBindings then work without being recreated. Note:
`auth can-i create pods/exec` checks a pod *named* `exec` and always answers `no` here; the
exec permission is checked with `--subresource=exec` as above.

### 4c. Driver versions from inside the guests (VMs without guest agent, or no exec allowed)

Run the read-only collector in each Windows VM (Ansible, GPO...), always with `-OutFile`
(Windows PowerShell 5.1 redirection writes UTF-16, which the tool cannot read), concatenate the
files, and pass them to the audit:

```powershell
powershell -ExecutionPolicy Bypass -File collect-guest-drivers.ps1 -Namespace <namespace> -VmName <vm name> -OutFile <vm>.csv
```

```bash
python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --drivers-csv all-drivers.csv \
  --cluster-name prod --out report-prod
```

### 4d. Offline, from a support bundle (no cluster access, no driver data)

```bash
python3 harvester-reports.pyz audit --bundle supportbundle_xxx.zip --cluster-name prod --out report-prod
```

## 5. Read the report

Open `report-prod/report.html` in a browser. Start with the critical findings at the top,
then warnings; each one lists the affected VMs, why it matters and the fix. The guest drivers
section shows which driver versions run on how many VMs. `vms.csv`, `findings.csv` and
`drivers.csv` are the same data in tabular form, `report.json` is for scripting.

Audited several clusters? `python3 harvester-reports.pyz merge report-prod/report.json report-dr/report.json --out report-all` combines them into one report.

## 6. Clean up

With the administrator kubeconfig, once the audits are done:

```bash
for ns in $(kubectl get rolebinding -A --field-selector metadata.name=harvester-reports-guest-drivers \
            -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}'); do
  kubectl -n "$ns" delete rolebinding harvester-reports-guest-drivers
done
kubectl delete -f examples/rbac-guest-drivers.yaml -f examples/rbac-readonly.yaml --ignore-not-found
rm -f audit.yaml
```

The token also expires by itself (24 hours above).
