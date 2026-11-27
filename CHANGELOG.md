# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/): MAJOR for incompatible CLI or output format
changes (CSV columns, JSON keys), MINOR for new rules or options, PATCH for fixes.

## [Unreleased]

### Fixed

- Release script tests no longer depend on whether the current version is already released.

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
