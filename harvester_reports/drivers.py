"""Optional guest driver inventory supplied by the operator (CSV)."""
import csv
import re
from typing import Dict, List, Tuple

REQUIRED_COLUMNS = ("namespace", "vm", "driver_name", "driver_version")
_LEADING_DIGITS = re.compile(r"\d+")


def load_driver_csv(path: str) -> Dict[Tuple[str, str], List[dict]]:
    out: Dict[Tuple[str, str], List[dict]] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError("%s: missing column(s): %s" % (path, ", ".join(missing)))
        for row in reader:
            key = (row["namespace"].strip(), row["vm"].strip())
            out.setdefault(key, []).append({"name": row["driver_name"].strip(), "version": row["driver_version"].strip()})
    return out


def apply_drivers(vms, drivers) -> None:
    for vm in vms:
        vm.drivers = drivers.get(vm.key, vm.drivers)


def version_tuple(v: str):
    """Compare versions by the leading digit run of each dot-separated part (e.g. "51rc1" -> 51)."""
    parts = []
    for p in str(v).split("."):
        m = _LEADING_DIGITS.match(p)
        parts.append(int(m.group()) if m else 0)
    return tuple(parts)
