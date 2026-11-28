"""Storage interface: where run artefacts go.

The local implementation writes one directory per run. A hosted implementation can keep
metadata in a database and artefacts in an object store behind the same protocol.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

# At most 64 characters, well below the 255-byte limit of common file systems.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?<!\.)$")
# Windows device names are unusable as file names, with or without an extension.
_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\..*)?$", re.IGNORECASE)


class Storage(Protocol):
    def write_artifact(self, tenant_id: str, run_id: str, name: str, data: bytes) -> str:
        """Store an artefact for a run and return a reference to it."""
        ...

    def read_artifact(self, tenant_id: str, run_id: str, name: str) -> bytes: ...


@dataclass(frozen=True)
class LocalStorage:
    """Stores each run under ``<root>/<tenant_id>/<run_id>/``; references are names."""

    root: Path

    def run_dir(self, tenant_id: str, run_id: str) -> Path:
        _check_name(tenant_id)
        _check_name(run_id)
        return self.root / tenant_id / run_id

    def artifact_path(self, tenant_id: str, run_id: str, name: str) -> Path:
        parts = name.split("/")
        for part in parts:
            _check_name(part)
        return self.run_dir(tenant_id, run_id).joinpath(*parts)

    def write_artifact(self, tenant_id: str, run_id: str, name: str, data: bytes) -> str:
        path = self.artifact_path(tenant_id, run_id, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return name

    def read_artifact(self, tenant_id: str, run_id: str, name: str) -> bytes:
        return self.artifact_path(tenant_id, run_id, name).read_bytes()


def is_safe_name(name: str) -> bool:
    """True when ``name`` is usable as one path segment on every supported platform."""
    return bool(_SAFE_NAME.fullmatch(name)) and not _RESERVED.fullmatch(name)


def _check_name(name: str) -> None:
    if not is_safe_name(name):
        raise ValueError(f"unsafe storage name: {name!r}")
