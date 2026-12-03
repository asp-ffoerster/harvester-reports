# Quickstart

Five steps to a first report.

## 1. Check the prerequisites

```bash
python3 --version        # 3.9 or newer
kubectl version --client # only needed for a live audit
```

PyYAML is only needed for `--bundle` and `--config` (see [README.md](README.md#requirements)).

## 2. Download the tool

Download `harvester-reports-X.Y.Z.zip` from the release you want and unzip it: one folder with
the tool (`harvester-reports.pyz`, a single file, no installation), this guide, the RBAC and
configuration examples (`examples/`), the guest driver collector
(`scripts/collect-guest-drivers.ps1`) and `SHA256SUMS`. Check it with `sha256sum -c SHA256SUMS`
inside the folder. The commands below are run from that folder.

```bash
unzip harvester-reports-X.Y.Z.zip && cd harvester-reports-X.Y.Z && sha256sum -c SHA256SUMS
```

The release also lists `harvester-reports.pyz` and the Python wheel on their own, for tools that
pin them. From a clone, `scripts/build-pyz.sh` writes `dist/harvester-reports.pyz`.

## 3. Apply the read-only RBAC and get a kubeconfig

The RBAC files are in the `examples/` folder of the zip (and of the repository).
`rbac-readonly.yaml` can be applied as-is; only change the ServiceAccount namespace (`default`)
if your policy requires another one, and then use it everywhere below.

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
```

Skip this step for a `--bundle` audit (step 4, second command).

## 4. Run the audit

Live cluster:

```bash
python3 harvester-reports.pyz audit --kubeconfig ./audit.yaml --cluster-name prod --out report-prod
```

Add `--collect-guest-drivers` to also read the driver versions of the Windows guests through
their guest agent (see [README.md](README.md#guest-drivers)). It needs exec in the namespaces of
the VMs, on top of the read-only role. `examples/rbac-guest-drivers.yaml` grants it in `default`
only: **adapt it** by creating the same RoleBinding in every namespace that has VMs, then check:

```bash
kubectl apply -f examples/rbac-guest-drivers.yaml
for ns in $(kubectl get vm -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | sort -u); do
  kubectl -n "$ns" create rolebinding harvester-reports-guest-drivers \
    --clusterrole=harvester-reports-guest-drivers --serviceaccount=default:harvester-reports \
    --dry-run=client -o yaml | kubectl apply -f -
done
kubectl --kubeconfig ./audit.yaml auth can-i create pods/exec -n <a VM namespace>   # yes
```

Without it the audit still runs: one warning per namespace without exec, no driver data there.

Offline support bundle:

```bash
python3 harvester-reports.pyz audit --bundle supportbundle_xxx.zip --cluster-name prod --out report-prod
```

## 5. Read the report

Open `report-prod/report.html` in a browser. Start with the critical findings at the top,
then warnings; each one lists the affected VMs, why it matters and the fix. The guest drivers
section shows which driver versions run on how many VMs. `vms.csv`, `findings.csv` and
`drivers.csv` are the same data in tabular form, `report.json` is for scripting.

Audited several clusters? `python3 harvester-reports.pyz merge report-prod/report.json report-dr/report.json --out report-all` combines them into one report.
