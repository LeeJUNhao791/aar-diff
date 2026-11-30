"""Shared exit codes, bounded input limits, and stable error types for aar-diff."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

EXIT_COMPATIBLE = 0
EXIT_BREAKING = 1
EXIT_INVALID = 2

# Explicit static resource ceilings to prevent zip bombs and unbounded parsing.
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024  # 256 MiB
MAX_ENTRY_BYTES = 128 * 1024 * 1024    # 128 MiB per extracted entry
MAX_ARCHIVE_ENTRIES = 50_000
MAX_CLASS_BYTES = 16 * 1024 * 1024     # 16 MiB per .class file
MAX_MANIFEST_BYTES = 8 * 1024 * 1024   # 8 MiB for AndroidManifest.xml
MAX_FINDINGS = 500


@dataclass
class AarDiffError(Exception):
    """Structured domain/input error mapped to CLI exit code 2."""

    code: str
    message: str
    location: str = "input"

    def __str__(self) -> str:
        return self.message

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "invalid",
            "error": {
                "code": self.code,
                "message": self.message,
                "location": self.location,
            },
        }


def read_bounded_bytes(stream: Any, max_bytes: int, location: str, label: str = "entry") -> bytes:
    """Read at most max_bytes + 1 bytes from a binary stream, raising E_LIMIT if exceeded."""
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise AarDiffError(
            "E_LIMIT",
            f"{label} exceeds maximum supported size of {max_bytes} bytes.",
            location,
        )
    return data
