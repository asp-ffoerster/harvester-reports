"""Load a Harvester support bundle (directory or zip) into a Snapshot."""
import os
import tempfile
import zipfile

from harvester_reports.config import YAML_REQUIRED
from harvester_reports.errors import SourceError, make_error
from harvester_reports.snapshot import Snapshot

# file name in a bundle -> (kind, api group directory or None for any)
FILES = {
    "virtualmachines.yaml": ("VirtualMachine", "kubevirt.io"),
    "virtualmachineinstances.yaml": ("VirtualMachineInstance", "kubevirt.io"),
    "kubevirts.yaml": ("KubeVirt", "kubevirt.io"),
    "nodes.yaml": ("Node", "v1"),
    "network-attachment-definitions.yaml": ("NetworkAttachmentDefinition", "k8s.cni.cncf.io"),
    "settings.yaml": ("Setting", "harvesterhci.io"),
}


def _find_yamls(root: str):
    for dirpath, dirnames, _ in os.walk(root):
        if os.path.basename(dirpath) == "yamls" and {"cluster", "namespaced"} & set(dirnames):
            return dirpath
    return None


def _group_of(path: str, yamls: str) -> str:
    parts = os.path.relpath(path, yamls).split(os.sep)
    # cluster/<group>/<version>/<file> or namespaced/<ns>/<group>/<version>/<file>
    if parts[0] == "cluster":
        return parts[1]
    return parts[2]


def _reason(exc: Exception) -> str:
    """Describe a read error without quoting the file content (YAML errors embed a snippet)."""
    if isinstance(exc, OSError):
        return exc.strerror or type(exc).__name__
    mark = getattr(exc, "problem_mark", None)
    if mark is not None:
        return "invalid YAML at line %d" % (mark.line + 1)
    return "invalid YAML"


def _load_dir(root: str) -> Snapshot:
    try:
        import yaml
    except ImportError:
        raise ImportError(YAML_REQUIRED)
    snap = Snapshot(source="bundle")
    yamls = _find_yamls(root)
    if yamls is None:
        raise SourceError("no yamls/ directory found in the bundle", code="bundle_no_yamls")
    for dirpath, _, files in os.walk(yamls):
        for name in files:
            if name not in FILES:
                continue
            kind, group = FILES[name]
            path = os.path.join(dirpath, name)
            if _group_of(path, yamls) != group:
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    doc = yaml.load(fh, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
            except (OSError, yaml.YAMLError) as exc:
                rel = os.path.relpath(path, yamls).replace(os.sep, "/")
                snap.errors.append(make_error("bundle_file_unreadable", "cannot read %s: %s" % (rel, _reason(exc)),
                                              kind=kind, target=rel))
                continue
            snap.add(kind, doc.get("items") or [])
    return snap


def load_bundle(path: str) -> Snapshot:
    if not os.path.exists(path):
        raise SourceError("bundle not found: %s" % path, code="bundle_no_yamls")
    if zipfile.is_zipfile(path):
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(path) as zf:
                for member in zf.namelist():
                    if ("/yamls/" in "/" + member and member.endswith(".yaml")
                            and os.path.basename(member) in FILES):
                        zf.extract(member, tmp)
            return _load_dir(tmp)
    return _load_dir(path)
