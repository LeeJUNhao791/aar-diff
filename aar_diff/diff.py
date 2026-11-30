"""Four-dimensional binary compatibility diff orchestrator for Android AAR/APK/JAR archives."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
from pathlib import Path
from typing import Any
from zipfile import BadZipFile, ZipFile
from zlib import error as ZlibError

from .classfile import JvmScanResult, diff_jvm_api, scan_archive_jvm
from .elf_diff import ElfLibraryInfo, diff_native_and_page_size, scan_archive_elf
from .errors import (
    EXIT_BREAKING,
    EXIT_COMPATIBLE,
    MAX_ARCHIVE_BYTES,
    MAX_ARCHIVE_ENTRIES,
    AarDiffError,
    read_bounded_bytes,
)
from .manifest_diff import ManifestInfo, diff_manifest, scan_archive_manifest

SUPPORTED_EXTENSIONS = {".aar", ".apk", ".jar"}


@dataclass
class ArchiveSnapshot:
    """In-memory snapshot and parsed surfaces of a single archive."""

    display_path: str
    archive_type: str
    sha256: str
    size_bytes: int
    jvm: JvmScanResult
    elf_libs: dict[tuple[str, str], ElfLibraryInfo]
    manifest: ManifestInfo


def _detect_archive_type(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        raise AarDiffError(
            "E_INVALID_ARCHIVE",
            f"Unsupported archive extension {suffix or '(none)'!r}; expected .aar, .apk, or .jar.",
            str(path),
        )
    return suffix[1:]


def _validate_zip_entries(archive: ZipFile, location: str) -> None:
    entries = archive.infolist()
    if len(entries) > MAX_ARCHIVE_ENTRIES:
        raise AarDiffError(
            "E_LIMIT",
            f"Archive contains {len(entries)} entries (limit {MAX_ARCHIVE_ENTRIES}).",
            location,
        )
    seen: set[str] = set()
    for entry in entries:
        name = entry.filename
        if "\\" in name or name.startswith("/"):
            raise AarDiffError("E_INVALID_ARCHIVE", f"Unsafe archive entry path: {name!r}.", location)
        parts = [part for part in name.split("/") if part]
        if ".." in parts:
            raise AarDiffError("E_INVALID_ARCHIVE", f"Path traversal archive entry: {name!r}.", location)
        if not entry.is_dir():
            if name in seen:
                raise AarDiffError("E_INVALID_ARCHIVE", f"Duplicate archive entry: {name!r}.", location)
            seen.add(name)


def inspect_archive(archive_path: str | Path) -> ArchiveSnapshot:
    """Read, validate, hash, and extract all 4 audit surfaces from one archive."""
    raw_str = str(archive_path)
    if "\x00" in raw_str:
        raise AarDiffError("E_IO", "Archive path contains NUL byte.", raw_str)

    path = Path(archive_path)
    archive_type = _detect_archive_type(path)
    try:
        if not path.exists():
            raise AarDiffError("E_IO", f"Archive file does not exist: {raw_str}", raw_str)
        if not path.is_file():
            raise AarDiffError("E_IO", f"Archive path is not a regular file: {raw_str}", raw_str)
        with path.open("rb") as handle:
            raw_bytes = read_bounded_bytes(handle, MAX_ARCHIVE_BYTES, raw_str, "archive")
    except AarDiffError:
        raise
    except OSError as exc:
        raise AarDiffError("E_IO", f"Failed to read archive {raw_str}: {exc}", raw_str) from exc

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    try:
        with ZipFile(io.BytesIO(raw_bytes)) as archive:
            _validate_zip_entries(archive, raw_str)
            manifest = scan_archive_manifest(archive, raw_str, archive_type)
            jvm = scan_archive_jvm(archive, raw_str, archive_type)
            elf_libs = scan_archive_elf(archive, raw_str)
    except AarDiffError:
        raise
    except (BadZipFile, EOFError, ZlibError, RuntimeError, NotImplementedError) as exc:
        raise AarDiffError("E_INVALID_ARCHIVE", f"Invalid ZIP/archive {raw_str}: {exc}", raw_str) from exc

    return ArchiveSnapshot(
        display_path=raw_str,
        archive_type=archive_type,
        sha256=sha256,
        size_bytes=len(raw_bytes),
        jvm=jvm,
        elf_libs=elf_libs,
        manifest=manifest,
    )


def compare_archives(
    old_path: str | Path,
    new_path: str | Path,
    *,
    allow_permission_additions: bool = False,
    tool_version: str = "0.1.0-preview.1",
) -> dict[str, Any]:
    """Run the 4-dimensional compatibility audit comparing old_path -> new_path."""
    old_snap = inspect_archive(old_path)
    new_snap = inspect_archive(new_path)

    jvm_report, jvm_breaking, jvm_warnings = diff_jvm_api(old_snap.jvm, new_snap.jvm)
    jni_report, page_report, elf_breaking, elf_warnings = diff_native_and_page_size(
        old_snap.elf_libs, new_snap.elf_libs
    )
    manifest_report, manifest_breaking, manifest_warnings = diff_manifest(
        old_snap.manifest,
        new_snap.manifest,
        allow_permission_additions=allow_permission_additions,
    )

    breaking_changes = sorted(
        [*jvm_breaking, *elf_breaking, *manifest_breaking],
        key=lambda item: (item["dimension"], item["code"], item["subject"]),
    )
    warnings = sorted(
        [*jvm_warnings, *elf_warnings, *manifest_warnings],
        key=lambda item: (item["dimension"], item["code"], item["subject"]),
    )

    status = "breaking" if breaking_changes else "compatible"
    exit_code = EXIT_BREAKING if breaking_changes else EXIT_COMPATIBLE

    additive_count = (
        len(jvm_report["added_classes"])
        + len(jvm_report["added_methods"])
        + len(jvm_report["added_fields"])
        + len(jni_report["added_abis"])
        + len(jni_report["added_libraries"])
        + len(jni_report["added_jni_symbols"])
        + len(page_report["improved_libraries"])
    )

    return {
        "schema_version": 1,
        "tool": "aar-diff",
        "tool_version": tool_version,
        "status": status,
        "exit_code": exit_code,
        "inputs": {
            "old": {
                "path": old_snap.display_path,
                "archive_type": old_snap.archive_type,
                "sha256": old_snap.sha256,
                "size_bytes": old_snap.size_bytes,
            },
            "new": {
                "path": new_snap.display_path,
                "archive_type": new_snap.archive_type,
                "sha256": new_snap.sha256,
                "size_bytes": new_snap.size_bytes,
            },
        },
        "options": {
            "allow_permission_additions": allow_permission_additions,
        },
        "summary": {
            "breaking_count": len(breaking_changes),
            "warning_count": len(warnings),
            "additive_count": additive_count,
            "dimensions": {
                "jvm_api": jvm_report["status"],
                "native_jni": jni_report["status"],
                "page_size_16kb": page_report["status"],
                "manifest": manifest_report["status"],
            },
        },
        "breaking_changes": breaking_changes,
        "warnings": warnings,
        "dimensions": {
            "jvm_api": jvm_report,
            "native_jni": jni_report,
            "page_size_16kb": page_report,
            "manifest": manifest_report,
        },
        "scope_limits": [
            "Static binary diff only: compatible status does not verify runtime execution, JNI RegisterNatives bindings, ProGuard/R8 keep rules, or device acceptance.",
        ],
    }
