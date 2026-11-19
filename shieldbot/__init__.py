"""ShieldBot containment research prototype."""

from .jepa_world_model import JEPAConfig, SyscallJEPAWorldModel
from .semantic_hasher import Action, Evidence, Resource, SyscallEvent, Tag, build_evidence

__version__ = "0.3.0"
__all__ = [
    "Action", "Evidence", "JEPAConfig", "Resource", "SyscallEvent",
    "SyscallJEPAWorldModel", "Tag", "build_evidence",
]
