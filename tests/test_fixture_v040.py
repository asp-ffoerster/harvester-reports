"""The fixture bundle exercises every 0.4.0 rule with fictitious objects (see the fixture files)."""
import os

import pytest

from harvester_reports.api import audit

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "bundle")


@pytest.fixture(scope="module")
def cluster():
    return audit(bundle=FIXTURE).clusters[0]


def findings(cluster, rule_id):
    return {f.target: f.severity for f in cluster.findings if f.rule_id == rule_id}


@pytest.mark.parametrize("rule_id, expected", [
    ("VM-NOT-MIGRATABLE", {"demo/win-legacy": "critical"}),
    ("VM-MIGRATION-TARGETS", {"demo/linux-app": "critical", "demo/win-dc01": "warning"}),
    ("EVICTION-STRATEGY-NONE", {"demo/win-legacy": "warning"}),
    ("CLUSTER-N1-HEADROOM", {"node-a": "warning"}),
    ("VMI-PAUSED-OR-ERROR", {"demo/win-legacy": "critical"}),
    ("MIGRATION-FAILURE-HISTORY", {"demo/linux-app": "warning"}),
    ("UPGRADE-MIGRATION-FAILURE-POLICY", {"settings/upgrade-config": "warning"}),
    ("VMI-OUTDATED-LAUNCHER", {"demo/linux-app": "warning"}),
    ("VM-RESTART-REQUIRED", {"demo/win-dc01": "info"}),
    ("WIN-MEMORY-HOTPLUG-NO-DRIVER", {"demo/win-modern": "critical", "demo/win-dc01": "info"}),
    ("WIN-SQL-SOCKET-LIMIT", {"demo/win-sql": "warning", "demo/win-legacy": "info"}),
    ("WIN-SQL-64LP-NUMA", {"demo/win-sql": "critical"}),
    ("WIN-TPM-NOT-PERSISTENT", {"demo/win-dc01": "info", "demo/win-modern": "info"}),
    ("WIN-LEFTOVER-DEVICES", {"demo/win-sql": "info"}),
    ("BACKUP-COVERAGE", {"demo/win-dc01": "warning", "demo/win-modern": "warning", "demo/linux-app": "info",
                         "demo/win-sql": "info", "settings/csi-driver-config": "warning"}),
    ("SNAPSHOT-ACCUMULATION", {"demo/win-dc01": "info"}),
    ("LONGHORN-REDUNDANCY", {"demo/win-dc01": "warning", "demo/win-modern": "critical",
                             "longhorn/replica-soft-anti-affinity": "warning"}),
    ("NO-STORAGE-NETWORK", {"settings/storage-network": "warning"}),
    ("DISK-FILESYSTEM-MODE", {"demo/win-sql": "info"}),
    ("NET-MTU-CONSISTENCY", {"clusternetwork/vmnet": "warning"}),
    ("RUNSTRATEGY-HA-GAP", {"demo/win-legacy": "info"}),
    ("CLUSTER-RESILIENCE-SETTINGS", {"settings/auto-rotate-rke2-certs": "info", "settings/ntp-servers": "warning"}),
    ("NODE-HYGIENE", {"node-d": "info", "nodes/kernel": "info", "nodes/os-image": "info"}),
])

def test_fixture_findings(cluster, rule_id, expected):
    assert findings(cluster, rule_id) == expected


def test_fixture_cpu_model_tsx_case_and_heterogeneous_host_models(cluster):
    got = findings(cluster, "CPU-MODEL-NOT-PORTABLE")
    assert got["demo/win-dc01"] == "critical"  # named model missing on node-a and node-b
    assert set(got.values()) == {"critical"}  # node-c reports another host model


def test_fixture_migration_targets_na_without_launcher_pod(cluster):
    assert cluster.counts["VM-MIGRATION-TARGETS"] == {"pass": 2, "finding": 2, "na": 1}


def test_fixture_exercises_every_0_4_0_rule(cluster):
    from harvester_reports.rules.availability_rules import AVAILABILITY_RULES
    from harvester_reports.rules.cluster_rules import CLUSTER_RULES
    from harvester_reports.rules.storage_rules import STORAGE_RULES
    from harvester_reports.rules.windows_rules import WINDOWS_RULES
    new = AVAILABILITY_RULES + WINDOWS_RULES + STORAGE_RULES + CLUSTER_RULES
    assert len(new) == 24
    for rule in new:
        assert cluster.counts[rule.id]["finding"] >= 1, rule.id
