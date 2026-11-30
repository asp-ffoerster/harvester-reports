from dataclasses import dataclass, field
from typing import Dict, List, Tuple

KINDS = (
    "VirtualMachine", "VirtualMachineInstance", "NetworkAttachmentDefinition",
    "Node", "Setting", "KubeVirt",
)


@dataclass
class Snapshot:
    """Raw objects read from one cluster, whatever the source."""
    source: str
    objects: Dict[str, List[dict]] = field(default_factory=dict)
    guest: Dict[Tuple[str, str], dict] = field(default_factory=dict)
    errors: List[dict] = field(default_factory=list)  # structured errors, see errors.py

    def add(self, kind: str, items: List[dict]) -> None:
        self.objects.setdefault(kind, []).extend(items)
