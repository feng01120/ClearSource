"""Dataclasses used as ClearSource's public data contract."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class AppEntry:
    id: str
    name: str
    version: str = ""
    publisher: str = ""
    install_location: str = ""
    uninstall_string: str = ""
    quiet_uninstall_string: str = ""
    install_date: str = ""
    estimated_size_kb: int = 0
    kind: str = "registry"          # registry | msi | appx
    scope: str = "machine"          # machine | user
    source_key: str = ""            # registry key path or PackageFullName
    is_system: bool = False
    protected: bool = False
    signature: str = "unknown"
    raw: dict[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("raw", None)
        return d


@dataclass
class Finding:
    id: str
    domain: str
    severity: str                   # high | medium | info
    title: str
    detail: str = ""
    evidence: list[str] = field(default_factory=list)
    app_id: str | None = None
    action: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}
