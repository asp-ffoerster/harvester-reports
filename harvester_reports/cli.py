import argparse
import datetime
import sys
from typing import List, Optional

from harvester_reports import __version__
from harvester_reports.config import load_config
from harvester_reports.drivers import apply_drivers, load_driver_csv
from harvester_reports.metrics import collect_metrics
from harvester_reports.model import build_model
from harvester_reports.report.html import write_html
from harvester_reports.report.tabular import write_csv, write_json
from harvester_reports.rules.base import all_rules, run_rules
from harvester_reports.sources.bundle import load_bundle
from harvester_reports.errors import HarvesterReportsError
from harvester_reports.sources.live import load_live


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="harvester-reports")
    p.add_argument("--version", action="version", version="harvester-reports " + __version__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit", help="audit the VMs of one cluster")
    src = a.add_mutually_exclusive_group(required=True)
    src.add_argument("--bundle", help="support bundle directory or zip")
    src.add_argument("--kubeconfig", help="kubeconfig of the cluster (live, read-only)")
    a.add_argument("--context", help="kubeconfig context")
    a.add_argument("--no-guest", action="store_true", help="do not query guest agent information")
    a.add_argument("--drivers-csv", help="CSV with namespace,vm,driver_name,driver_version")
    a.add_argument("--prometheus", help="Prometheus URL of Rancher Monitoring")
    a.add_argument("--prometheus-token-file", help="file containing a bearer token")
    a.add_argument("--window", default="24h", help="metrics window, e.g. 24h")
    a.add_argument("--config", help="YAML file overriding thresholds")
    a.add_argument("--cluster-name", default="cluster", help="name shown in the report")
    a.add_argument("--out", required=True, help="output directory")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = parser().parse_args(argv)
    try:
        return _audit(args)
    except HarvesterReportsError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def _audit(args) -> int:
    config = load_config(args.config)
    if args.bundle:
        snap = load_bundle(args.bundle)
    else:
        snap = load_live(args.kubeconfig, args.context, guest=not args.no_guest)
    vms, cluster = build_model(snap, config)
    if args.drivers_csv:
        apply_drivers(vms, load_driver_csv(args.drivers_csv))
    if args.prometheus:
        token = None
        if args.prometheus_token_file:
            with open(args.prometheus_token_file, encoding="utf-8") as fh:
                token = fh.read().strip()
        cluster.errors.extend(collect_metrics(vms, args.prometheus, token, args.window))
    findings, counts = run_rules(vms, cluster, config)
    meta = {"cluster": args.cluster_name, "source": snap.source, "version": __version__,
            "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    write_csv(args.out, vms, findings)
    write_json(args.out, meta, vms, cluster, findings, counts)
    write_html(args.out, meta, vms, cluster, findings, counts, all_rules())
    print("%d VMs, %d findings, report in %s/report.html" % (len(vms), len(findings), args.out))
    for err in cluster.errors:
        print("warning: " + err["message"], file=sys.stderr)
    return 0 if vms else 1


if __name__ == "__main__":
    sys.exit(main())
