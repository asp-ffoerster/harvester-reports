"""Default thresholds, overridable by a YAML file."""
import copy
import sys
from typing import Optional

YAML_REQUIRED = "PyYAML is required for --bundle and --config (pip install PyYAML, or the python3-PyYAML package)"

DEFAULTS = {
    "dc_name_patterns": [r"(^|[-_.])dc\d*([-_.]|$)", r"(^|[-_.])ddc\d*([-_.]|$)", r"(^|[-_.])ad\d+([-_.]|$)"],
    "dc_min_vcpu": 4,
    "dc_min_memory_gib": 8,
    "multiqueue_min_vcpu": 4,
    "large_vm_vcpu": 16,
    "large_vm_memory_gib": 128,
    "node_vcpu_ratio_warn": 2.0,
    "node_memory_ratio_warn": 0.9,
    # latest known SUSE VMDP driver versions (name substring -> version)
    "vmdp_latest": {"SUSE Network Driver": "2.6.1.51", "SUSE Block Driver": "2.6.0.24"},
    "metrics_throttle_warn": 0.05,
    "metrics_vcpu_delay_warn": 0.1,
    "metrics_rx_drops_warn": 1000,
}


def load_config(path: Optional[str]) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        try:
            import yaml
        except ImportError:
            raise ImportError(YAML_REQUIRED)
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError("%s: expected a YAML mapping of thresholds, got %s" % (path, type(data).__name__))
        unknown = sorted(set(data) - set(DEFAULTS))
        if unknown:
            print("warning: %s: unknown config key(s): %s" % (path, ", ".join(unknown)), file=sys.stderr)
        cfg.update(data)
    return cfg
