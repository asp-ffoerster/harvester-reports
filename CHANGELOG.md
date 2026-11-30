# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/): MAJOR for incompatible CLI or output format
changes (CSV columns, JSON keys), MINOR for new rules or options, PATCH for fixes.

## [0.2.0] - 2026-11-30

### Added

- Library API (`harvester_reports.audit`, `merge`, `render_html`, `render_csv`, `render_json`,
  `AuditResult`, `ClusterAudit`) for tools that embed the audit; it follows semver from 0.2.0.
- `audit()` accepts a progress callback and a per-call timeout for kubectl and Prometheus; a
  timeout is reported as a partial error.
- `merge` command and multi-cluster HTML report: global and per-cluster KPIs, a cluster column
  in the finding and VM tables.
- Exceptions `HarvesterReportsError`, `SourceError` and `ConfigError`; the CLI prints
  `error: <message>` and exits 1 instead of a traceback.
- Structured partial errors with stable codes (see the README "Library API" section).
- The release script also builds a wheel containing only the `harvester_reports` package.
- Threshold overrides are type-checked; a wrong type is a `ConfigError`.

### Changed

- `report.json` now uses the `AuditResult` layout (`schema_version`, `tool_version`,
  `generated_at`, `rules`, `clusters`); 0.1.0 reports are still read by `merge` and
  `AuditResult.from_dict`.
- `vms.csv` and `findings.csv` start with a `cluster` column.
- kubectl always runs with the given `--kubeconfig`, a private `--cache-dir` and an environment
  limited to `PATH` and `HOME`; the `KUBECONFIG` variable and `~/.kube` are never used.
  stderr lines mentioning a token or an Authorization header are redacted.
- The HTML report loads nothing from outside and works with scripts disabled; the VM filter box
  is added by a script at load time.
- A support bundle without a `yamls/` directory, a missing bundle path, a missing `kubectl` or a
  cluster where no resource could be read now stop the audit with a `SourceError`.

### Fixed

- Release script tests no longer depend on whether the current version is already released.
- Bundle and configuration read errors no longer quote the content of the file.

## [0.1.0] - 2026-11-27

### Added

- `audit` command reading a cluster from a support bundle (`--bundle`) or live through `kubectl`
  (`--kubeconfig`, read-only `get`/`list` only).
- 18 audit rules covering hardware (emulated NIC/disk), Windows tuning (Hyper-V enlightenments,
  clock timers), VM sizing (domain controller sizing and anti-affinity), guest agent presence,
  guest driver versions and mix, VM/node placement, network settings, live migration, node
  overcommit, and measured metrics (CPU throttling, vCPU delay, RX drops).
- Optional guest driver inventory CSV (`--drivers-csv`) and Prometheus metrics (`--prometheus`)
  feeding the corresponding rules.
- Self-contained HTML report with the SUSE colour palette, plus CSV and JSON reports for
  scripting.
- Single-file `dist/harvester-reports.pyz` zipapp, built with the standard library `zipapp`
  module, carrying no third-party dependency.
- Minimal prerequisites: Python 3.9+ and `kubectl` for live mode; PyYAML only for `--bundle` and
  `--config`, loaded lazily.
