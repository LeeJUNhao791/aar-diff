"""Pure Python standard-library JVM .class bytecode parser and API diffing."""

from __future__ import annotations

from dataclasses import dataclass
import io
import struct
from typing import Any
from zipfile import BadZipFile, ZipFile
from zlib import error as ZlibError

from .errors import (
    MAX_ARCHIVE_ENTRIES,
    MAX_CLASS_BYTES,
    MAX_ENTRY_BYTES,
    AarDiffError,
    read_bounded_bytes,
)

CLASSFILE_MAGIC = b"\xca\xfe\xba\xbe"

# JVM access flag constants (JVMS §4.1, §4.5, §4.6)
ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_PROTECTED = 0x0004
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_SUPER = 0x0020
ACC_BRIDGE = 0x0040
ACC_NATIVE = 0x0100
ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400
ACC_SYNTHETIC = 0x1000
ACC_ANNOTATION = 0x2000
ACC_ENUM = 0x4000
ACC_MODULE = 0x8000

# Fixed-width constant pool tag payload sizes (excluding 1-byte tag)
_CP_FIXED_SIZES = {
    3: 4,   # CONSTANT_Integer
    4: 4,   # CONSTANT_Float
    5: 8,   # CONSTANT_Long (occupies 2 CP slots)
    6: 8,   # CONSTANT_Double (occupies 2 CP slots)
    7: 2,   # CONSTANT_Class
    8: 2,   # CONSTANT_String
    9: 4,   # CONSTANT_Fieldref
    10: 4,  # CONSTANT_Methodref
    11: 4,  # CONSTANT_InterfaceMethodref
    12: 4,  # CONSTANT_NameAndType
    15: 3,  # CONSTANT_MethodHandle
    16: 2,  # CONSTANT_MethodType
    17: 4,  # CONSTANT_Dynamic
    18: 4,  # CONSTANT_InvokeDynamic
    19: 2,  # CONSTANT_Module
    20: 2,  # CONSTANT_Package
}


@dataclass(frozen=True)
class MemberInfo:
    """Exported JVM field or method signature."""

    name: str
    descriptor: str
    access_flags: int
    visibility: str
    is_static: bool
    is_final: bool
    is_abstract: bool
    is_native: bool


@dataclass(frozen=True)
class ClassInfo:
    """Parsed JVM class surface extracted from a .class file."""

    name: str
    super_name: str | None
    interfaces: tuple[str, ...]
    access_flags: int
    visibility: str
    major_version: int
    minor_version: int
    is_interface: bool
    is_final: bool
    is_abstract: bool
    is_enum: bool
    is_annotation: bool
    is_synthetic: bool
    is_module: bool
    fields: tuple[MemberInfo, ...]
    methods: tuple[MemberInfo, ...]


@dataclass
class JvmScanResult:
    """Aggregated JVM bytecode surface across an archive."""

    classes: dict[str, ClassInfo]
    sources: list[str]
    dex_files: list[str]
    note: str | None = None


def _visibility(flags: int) -> str:
    if flags & ACC_PUBLIC:
        return "public"
    if flags & ACC_PROTECTED:
        return "protected"
    if flags & ACC_PRIVATE:
        return "private"
    return "package"


def _decode_mutf8(raw: bytes) -> str:
    """Decode JVM Modified UTF-8 safely into valid UTF-8 text."""
    if b"\xc0\x80" in raw:
        raw = raw.replace(b"\xc0\x80", b"\x00")
    return raw.decode("utf-8", errors="replace")


def _require_bytes(data: bytes, pos: int, count: int, location: str) -> None:
    if pos + count > len(data):
        raise AarDiffError(
            "E_INVALID_CLASSFILE",
            f"Truncated .class file at offset {pos} (need {count} bytes).",
            location,
        )


def _skip_attributes(data: bytes, pos: int, count: int, location: str) -> int:
    for _ in range(count):
        _require_bytes(data, pos, 6, location)
        _, attr_length = struct.unpack_from(">HI", data, pos)
        pos += 6
        _require_bytes(data, pos, attr_length, location)
        pos += attr_length
    return pos


def parse_class_bytes(data: bytes, location: str = "<memory>") -> ClassInfo:
    """Parse a single JVM .class byte buffer into ClassInfo."""
    if len(data) > MAX_CLASS_BYTES:
        raise AarDiffError("E_LIMIT", f".class entry exceeds {MAX_CLASS_BYTES} bytes.", location)
    if len(data) < 10 or data[:4] != CLASSFILE_MAGIC:
        raise AarDiffError("E_INVALID_CLASSFILE", "Invalid .class magic header (expected 0xCAFEBABE).", location)

    minor_version, major_version, cp_count = struct.unpack_from(">HHH", data, 4)
    if cp_count < 1:
        raise AarDiffError("E_INVALID_CLASSFILE", "Invalid constant_pool_count (0).", location)

    pos = 10
    cp: list[tuple[int, Any] | None] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        _require_bytes(data, pos, 1, location)
        tag = data[pos]
        pos += 1
        if tag == 1:  # CONSTANT_Utf8
            _require_bytes(data, pos, 2, location)
            (length,) = struct.unpack_from(">H", data, pos)
            pos += 2
            _require_bytes(data, pos, length, location)
            cp[idx] = (tag, _decode_mutf8(data[pos : pos + length]))
            pos += length
            idx += 1
        elif tag == 7:  # CONSTANT_Class
            _require_bytes(data, pos, 2, location)
            (name_index,) = struct.unpack_from(">H", data, pos)
            cp[idx] = (tag, name_index)
            pos += 2
            idx += 1
        elif tag in _CP_FIXED_SIZES:
            size = _CP_FIXED_SIZES[tag]
            _require_bytes(data, pos, size, location)
            cp[idx] = (tag, None)
            pos += size
            idx += 2 if tag in (5, 6) else 1
        else:
            raise AarDiffError(
                "E_INVALID_CLASSFILE",
                f"Unsupported constant pool tag {tag} at index {idx}.",
                location,
            )

    def resolve_utf8(cp_idx: int, context: str) -> str:
        if not (1 <= cp_idx < cp_count) or cp[cp_idx] is None or cp[cp_idx][0] != 1:
            raise AarDiffError(
                "E_INVALID_CLASSFILE",
                f"Invalid UTF-8 constant pool index {cp_idx} for {context}.",
                location,
            )
        return cp[cp_idx][1]

    def resolve_class_name(cp_idx: int, context: str) -> str:
        if not (1 <= cp_idx < cp_count) or cp[cp_idx] is None or cp[cp_idx][0] != 7:
            raise AarDiffError(
                "E_INVALID_CLASSFILE",
                f"Invalid Class constant pool index {cp_idx} for {context}.",
                location,
            )
        return resolve_utf8(cp[cp_idx][1], context)

    _require_bytes(data, pos, 8, location)
    access_flags, this_class, super_class, interfaces_count = struct.unpack_from(">HHHH", data, pos)
    pos += 8

    class_name = resolve_class_name(this_class, "this_class")
    super_name = resolve_class_name(super_class, "super_class") if super_class != 0 else None

    _require_bytes(data, pos, interfaces_count * 2, location)
    interfaces: list[str] = []
    for _ in range(interfaces_count):
        (iface_idx,) = struct.unpack_from(">H", data, pos)
        pos += 2
        interfaces.append(resolve_class_name(iface_idx, "interface"))

    def parse_members(member_kind: str) -> tuple[MemberInfo, ...]:
        nonlocal pos
        _require_bytes(data, pos, 2, location)
        (count,) = struct.unpack_from(">H", data, pos)
        pos += 2
        items: list[MemberInfo] = []
        for _ in range(count):
            _require_bytes(data, pos, 8, location)
            m_flags, name_idx, desc_idx, attr_count = struct.unpack_from(">HHHH", data, pos)
            pos += 8
            pos = _skip_attributes(data, pos, attr_count, location)
            name = resolve_utf8(name_idx, f"{member_kind}_name")
            descriptor = resolve_utf8(desc_idx, f"{member_kind}_descriptor")
            if m_flags & ACC_SYNTHETIC:
                continue
            if member_kind == "method" and name == "<clinit>":
                continue
            vis = _visibility(m_flags)
            if vis in ("public", "protected"):
                items.append(
                    MemberInfo(
                        name=name,
                        descriptor=descriptor,
                        access_flags=m_flags,
                        visibility=vis,
                        is_static=bool(m_flags & ACC_STATIC),
                        is_final=bool(m_flags & ACC_FINAL),
                        is_abstract=bool(m_flags & ACC_ABSTRACT),
                        is_native=bool(m_flags & ACC_NATIVE),
                    )
                )
        return tuple(items)

    fields = parse_members("field")
    methods = parse_members("method")

    # Validate class-level attribute table bounds when present.
    _require_bytes(data, pos, 2, location)
    (class_attr_count,) = struct.unpack_from(">H", data, pos)
    pos += 2
    _skip_attributes(data, pos, class_attr_count, location)

    return ClassInfo(
        name=class_name,
        super_name=super_name,
        interfaces=tuple(sorted(interfaces)),
        access_flags=access_flags,
        visibility=_visibility(access_flags),
        major_version=major_version,
        minor_version=minor_version,
        is_interface=bool(access_flags & ACC_INTERFACE),
        is_final=bool(access_flags & ACC_FINAL),
        is_abstract=bool(access_flags & ACC_ABSTRACT),
        is_enum=bool(access_flags & ACC_ENUM),
        is_annotation=bool(access_flags & ACC_ANNOTATION),
        is_synthetic=bool(access_flags & ACC_SYNTHETIC),
        is_module=bool(access_flags & ACC_MODULE),
        fields=fields,
        methods=methods,
    )


def _scan_jar_bytes(jar_bytes: bytes, source_label: str, classes: dict[str, ClassInfo]) -> None:
    try:
        with ZipFile(io.BytesIO(jar_bytes)) as jar:
            entries = jar.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                raise AarDiffError(
                    "E_LIMIT",
                    f"{source_label} has too many entries ({len(entries)} > {MAX_ARCHIVE_ENTRIES}).",
                    source_label,
                )
            for entry in sorted(entries, key=lambda item: item.filename):
                if entry.is_dir() or not entry.filename.endswith(".class"):
                    continue
                location = f"{source_label}!/{entry.filename}"
                with jar.open(entry) as stream:
                    raw = read_bounded_bytes(stream, MAX_CLASS_BYTES, location, ".class entry")
                parsed = parse_class_bytes(raw, location)
                classes[parsed.name] = parsed
    except (BadZipFile, EOFError, ZlibError, RuntimeError) as exc:
        raise AarDiffError("E_INVALID_ARCHIVE", f"Invalid JAR {source_label}: {exc}", source_label) from exc


def scan_archive_jvm(archive: ZipFile, archive_path: str, archive_type: str) -> JvmScanResult:
    """Extract JVM public classes from classes.jar/libs/*.jar or top-level .class entries."""
    classes: dict[str, ClassInfo] = {}
    sources: list[str] = []
    dex_files: list[str] = []

    names = sorted(e.filename for e in archive.infolist() if not e.is_dir())
    jar_entries = [name for name in names if name == "classes.jar" or (name.startswith("libs/") and name.endswith(".jar"))]
    class_entries = [name for name in names if name.endswith(".class")]
    dex_files = [name for name in names if name.startswith("classes") and name.endswith(".dex")]

    for jar_name in jar_entries:
        location = f"{archive_path}!/{jar_name}"
        try:
            with archive.open(jar_name) as stream:
                jar_bytes = read_bounded_bytes(stream, MAX_ENTRY_BYTES, location, jar_name)
        except (BadZipFile, EOFError, ZlibError, RuntimeError) as exc:
            raise AarDiffError("E_INVALID_ARCHIVE", f"Corrupt {jar_name}: {exc}", location) from exc
        sources.append(jar_name)
        _scan_jar_bytes(jar_bytes, location, classes)

    if not jar_entries and class_entries:
        sources.append(archive_type)
        for cls_name in class_entries:
            location = f"{archive_path}!/{cls_name}"
            try:
                with archive.open(cls_name) as stream:
                    raw = read_bounded_bytes(stream, MAX_CLASS_BYTES, location, cls_name)
            except (BadZipFile, EOFError, ZlibError, RuntimeError) as exc:
                raise AarDiffError("E_INVALID_ARCHIVE", f"Corrupt {cls_name}: {exc}", location) from exc
            parsed = parse_class_bytes(raw, location)
            classes[parsed.name] = parsed

    note = None
    if not sources and dex_files:
        note = (
            f"Archive contains DEX bytecode ({', '.join(dex_files)}) without classes.jar or .class files; "
            "JVM .class API diff is skipped for DEX-only archives."
        )
    elif not sources:
        note = "No classes.jar or JVM .class entries present in archive."

    return JvmScanResult(classes=classes, sources=sources, dex_files=dex_files, note=note)


def _is_exported_class(cls: ClassInfo) -> bool:
    if cls.is_synthetic or cls.is_module or cls.name.endswith("/package-info"):
        return False
    return cls.visibility == "public"


def _member_dict(class_name: str, member: MemberInfo) -> dict[str, Any]:
    return {
        "class": class_name,
        "name": member.name,
        "descriptor": member.descriptor,
        "visibility": member.visibility,
        "static": member.is_static,
    }


def diff_jvm_api(old_scan: JvmScanResult, new_scan: JvmScanResult) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare exported JVM class, method, and field surfaces between old and new scans."""
    breaking: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    if (not old_scan.sources or not new_scan.sources) and (old_scan.dex_files or new_scan.dex_files):
        notes = [item for item in (old_scan.note, new_scan.note) if item]
        return (
            {
                "status": "not_applicable",
                "note": " ".join(dict.fromkeys(notes)),
                "old_sources": old_scan.sources,
                "new_sources": new_scan.sources,
                "old_dex_files": old_scan.dex_files,
                "new_dex_files": new_scan.dex_files,
                "old_public_class_count": 0,
                "new_public_class_count": 0,
                "removed_classes": [],
                "added_classes": [],
                "removed_methods": [],
                "signature_changed_methods": [],
                "added_methods": [],
                "removed_fields": [],
                "changed_fields": [],
                "added_fields": [],
                "class_modifier_changes": [],
            },
            breaking,
            warnings,
        )

    if not old_scan.sources and not new_scan.sources:
        return (
            {
                "status": "not_applicable",
                "note": "Neither archive contains classes.jar or JVM .class entries.",
                "old_sources": [],
                "new_sources": [],
                "old_dex_files": old_scan.dex_files,
                "new_dex_files": new_scan.dex_files,
                "old_public_class_count": 0,
                "new_public_class_count": 0,
                "removed_classes": [],
                "added_classes": [],
                "removed_methods": [],
                "signature_changed_methods": [],
                "added_methods": [],
                "removed_fields": [],
                "changed_fields": [],
                "added_fields": [],
                "class_modifier_changes": [],
            },
            breaking,
            warnings,
        )

    old_public = {name: cls for name, cls in old_scan.classes.items() if _is_exported_class(cls)}
    new_public = {name: cls for name, cls in new_scan.classes.items() if _is_exported_class(cls)}

    removed_classes: list[dict[str, Any]] = []
    added_classes: list[str] = []
    removed_methods: list[dict[str, Any]] = []
    signature_changed_methods: list[dict[str, Any]] = []
    added_methods: list[dict[str, Any]] = []
    removed_fields: list[dict[str, Any]] = []
    changed_fields: list[dict[str, Any]] = []
    added_fields: list[dict[str, Any]] = []
    class_modifier_changes: list[dict[str, Any]] = []

    for cls_name in sorted(old_public):
        old_cls = old_public[cls_name]
        if cls_name not in new_public:
            demoted = cls_name in new_scan.classes
            item = {"class": cls_name, "reason": "visibility_narrowed" if demoted else "removed"}
            removed_classes.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "REMOVED_PUBLIC_CLASS",
                    "subject": cls_name,
                    "message": (
                        f"Public class {cls_name} became non-public ({new_scan.classes[cls_name].visibility})."
                        if demoted
                        else f"Public class {cls_name} was removed."
                    ),
                    "details": item,
                }
            )
            continue

        new_cls = new_public[cls_name]
        _check_class_compatibility(old_cls, new_cls, class_modifier_changes, breaking)
        _diff_class_methods(
            old_cls,
            new_cls,
            removed_methods,
            signature_changed_methods,
            added_methods,
            breaking,
        )
        _diff_class_fields(old_cls, new_cls, removed_fields, changed_fields, added_fields, breaking)

    for cls_name in sorted(new_public):
        if cls_name not in old_public:
            added_classes.append(cls_name)

    has_breaking = any(item["dimension"] == "jvm_api" for item in breaking)
    dimension_report = {
        "status": "breaking" if has_breaking else "compatible",
        "note": None,
        "old_sources": old_scan.sources,
        "new_sources": new_scan.sources,
        "old_dex_files": old_scan.dex_files,
        "new_dex_files": new_scan.dex_files,
        "old_public_class_count": len(old_public),
        "new_public_class_count": len(new_public),
        "removed_classes": removed_classes,
        "added_classes": added_classes,
        "removed_methods": removed_methods,
        "signature_changed_methods": signature_changed_methods,
        "added_methods": added_methods,
        "removed_fields": removed_fields,
        "changed_fields": changed_fields,
        "added_fields": added_fields,
        "class_modifier_changes": class_modifier_changes,
    }
    return dimension_report, breaking, warnings


def _check_class_compatibility(
    old_cls: ClassInfo,
    new_cls: ClassInfo,
    modifier_changes: list[dict[str, Any]],
    breaking: list[dict[str, Any]],
) -> None:
    cls_name = old_cls.name
    if old_cls.is_interface != new_cls.is_interface:
        item = {
            "class": cls_name,
            "change": "kind_changed",
            "old": "interface" if old_cls.is_interface else "class",
            "new": "interface" if new_cls.is_interface else "class",
        }
        modifier_changes.append(item)
        breaking.append(
            {
                "dimension": "jvm_api",
                "code": "CLASS_KIND_CHANGED",
                "subject": cls_name,
                "message": f"{cls_name} changed from {item['old']} to {item['new']}.",
                "details": item,
            }
        )
    if not old_cls.is_final and new_cls.is_final:
        item = {"class": cls_name, "change": "made_final"}
        modifier_changes.append(item)
        breaking.append(
            {
                "dimension": "jvm_api",
                "code": "CLASS_MADE_FINAL",
                "subject": cls_name,
                "message": f"Public class {cls_name} became final, breaking subclassing.",
                "details": item,
            }
        )
    if not old_cls.is_abstract and new_cls.is_abstract and not new_cls.is_interface:
        item = {"class": cls_name, "change": "made_abstract"}
        modifier_changes.append(item)
        breaking.append(
            {
                "dimension": "jvm_api",
                "code": "CLASS_MADE_ABSTRACT",
                "subject": cls_name,
                "message": f"Public class {cls_name} became abstract, breaking direct instantiation.",
                "details": item,
            }
        )
    if old_cls.super_name != new_cls.super_name:
        item = {
            "class": cls_name,
            "change": "superclass_changed",
            "old": old_cls.super_name,
            "new": new_cls.super_name,
        }
        modifier_changes.append(item)
        breaking.append(
            {
                "dimension": "jvm_api",
                "code": "SUPERCLASS_CHANGED",
                "subject": cls_name,
                "message": f"Public class {cls_name} changed superclass from {old_cls.super_name} to {new_cls.super_name}.",
                "details": item,
            }
        )
    removed_ifaces = sorted(set(old_cls.interfaces) - set(new_cls.interfaces))
    if removed_ifaces:
        item = {"class": cls_name, "change": "removed_interfaces", "interfaces": removed_ifaces}
        modifier_changes.append(item)
        breaking.append(
            {
                "dimension": "jvm_api",
                "code": "REMOVED_INTERFACE",
                "subject": cls_name,
                "message": f"Public class {cls_name} removed implemented interface(s): {', '.join(removed_ifaces)}.",
                "details": item,
            }
        )


def _diff_class_methods(
    old_cls: ClassInfo,
    new_cls: ClassInfo,
    removed_methods: list[dict[str, Any]],
    signature_changed_methods: list[dict[str, Any]],
    added_methods: list[dict[str, Any]],
    breaking: list[dict[str, Any]],
) -> None:
    cls_name = old_cls.name
    old_map = {(m.name, m.descriptor): m for m in old_cls.methods}
    new_map = {(m.name, m.descriptor): m for m in new_cls.methods}

    old_by_name: dict[str, set[str]] = {}
    new_by_name: dict[str, set[str]] = {}
    for m_name, m_desc in old_map:
        old_by_name.setdefault(m_name, set()).add(m_desc)
    for m_name, m_desc in new_map:
        new_by_name.setdefault(m_name, set()).add(m_desc)

    for key in sorted(old_map):
        old_m = old_map[key]
        m_name, m_desc = key
        if key in new_map:
            new_m = new_map[key]
            if old_m.visibility == "public" and new_m.visibility == "protected":
                item = {
                    **_member_dict(cls_name, old_m),
                    "change": "visibility_narrowed",
                    "old_visibility": old_m.visibility,
                    "new_visibility": new_m.visibility,
                }
                removed_methods.append(item)
                breaking.append(
                    {
                        "dimension": "jvm_api",
                        "code": "METHOD_VISIBILITY_NARROWED",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Method {cls_name}.{m_name}{m_desc} narrowed from public to protected.",
                        "details": item,
                    }
                )
            elif old_m.is_static != new_m.is_static:
                item = {
                    **_member_dict(cls_name, old_m),
                    "change": "static_changed",
                    "old_static": old_m.is_static,
                    "new_static": new_m.is_static,
                }
                removed_methods.append(item)
                breaking.append(
                    {
                        "dimension": "jvm_api",
                        "code": "METHOD_STATIC_CHANGED",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Method {cls_name}.{m_name}{m_desc} changed static modifier ({old_m.is_static} -> {new_m.is_static}).",
                        "details": item,
                    }
                )
            elif (
                not old_m.is_final
                and new_m.is_final
                and not new_cls.is_final
                and not new_m.is_static
                and m_name != "<init>"
            ):
                item = {**_member_dict(cls_name, old_m), "change": "made_final"}
                removed_methods.append(item)
                breaking.append(
                    {
                        "dimension": "jvm_api",
                        "code": "METHOD_MADE_FINAL",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Overridable method {cls_name}.{m_name}{m_desc} became final.",
                        "details": item,
                    }
                )
            elif not old_m.is_abstract and new_m.is_abstract and not new_cls.is_interface:
                item = {**_member_dict(cls_name, old_m), "change": "made_abstract"}
                removed_methods.append(item)
                breaking.append(
                    {
                        "dimension": "jvm_api",
                        "code": "METHOD_MADE_ABSTRACT",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Concrete method {cls_name}.{m_name}{m_desc} became abstract.",
                        "details": item,
                    }
                )
            continue

        new_only_descs = sorted(new_by_name.get(m_name, set()) - old_by_name.get(m_name, set()))
        if new_only_descs:
            item = {
                **_member_dict(cls_name, old_m),
                "old_descriptor": m_desc,
                "candidate_new_descriptors": new_only_descs,
            }
            signature_changed_methods.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "METHOD_SIGNATURE_CHANGED",
                    "subject": f"{cls_name}.{m_name}:{m_desc}",
                    "message": (
                        f"Method signature changed for {cls_name}.{m_name}: "
                        f"{m_desc} -> {', '.join(new_only_descs)}."
                    ),
                    "details": item,
                }
            )
        else:
            item = {**_member_dict(cls_name, old_m), "reason": "removed"}
            removed_methods.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "REMOVED_PUBLIC_METHOD",
                    "subject": f"{cls_name}.{m_name}:{m_desc}",
                    "message": f"Exported {old_m.visibility} method {cls_name}.{m_name}{m_desc} was removed.",
                    "details": item,
                }
            )

    for key in sorted(new_map):
        if key in old_map:
            continue
        new_m = new_map[key]
        added_methods.append(_member_dict(cls_name, new_m))
        if new_cls.is_interface and new_m.is_abstract:
            item = {**_member_dict(cls_name, new_m), "reason": "interface_abstract_method_added"}
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "INTERFACE_ABSTRACT_METHOD_ADDED",
                    "subject": f"{cls_name}.{new_m.name}:{new_m.descriptor}",
                    "message": (
                        f"Abstract method {cls_name}.{new_m.name}{new_m.descriptor} was added "
                        "to public interface, breaking existing implementors."
                    ),
                    "details": item,
                }
            )


def _diff_class_fields(
    old_cls: ClassInfo,
    new_cls: ClassInfo,
    removed_fields: list[dict[str, Any]],
    changed_fields: list[dict[str, Any]],
    added_fields: list[dict[str, Any]],
    breaking: list[dict[str, Any]],
) -> None:
    cls_name = old_cls.name
    old_map = {f.name: f for f in old_cls.fields}
    new_map = {f.name: f for f in new_cls.fields}

    for f_name in sorted(old_map):
        old_f = old_map[f_name]
        if f_name not in new_map:
            item = {**_member_dict(cls_name, old_f), "reason": "removed"}
            removed_fields.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "REMOVED_PUBLIC_FIELD",
                    "subject": f"{cls_name}.{f_name}:{old_f.descriptor}",
                    "message": f"Exported {old_f.visibility} field {cls_name}.{f_name} ({old_f.descriptor}) was removed.",
                    "details": item,
                }
            )
            continue

        new_f = new_map[f_name]
        if old_f.descriptor != new_f.descriptor:
            item = {
                **_member_dict(cls_name, old_f),
                "change": "type_changed",
                "old_descriptor": old_f.descriptor,
                "new_descriptor": new_f.descriptor,
            }
            changed_fields.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "FIELD_TYPE_CHANGED",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Field {cls_name}.{f_name} changed type from {old_f.descriptor} to {new_f.descriptor}.",
                    "details": item,
                }
            )
        elif old_f.visibility == "public" and new_f.visibility == "protected":
            item = {
                **_member_dict(cls_name, old_f),
                "change": "visibility_narrowed",
                "old_visibility": old_f.visibility,
                "new_visibility": new_f.visibility,
            }
            changed_fields.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "FIELD_VISIBILITY_NARROWED",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Field {cls_name}.{f_name} narrowed from public to protected.",
                    "details": item,
                }
            )
        elif old_f.is_static != new_f.is_static:
            item = {
                **_member_dict(cls_name, old_f),
                "change": "static_changed",
                "old_static": old_f.is_static,
                "new_static": new_f.is_static,
            }
            changed_fields.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "FIELD_STATIC_CHANGED",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Field {cls_name}.{f_name} changed static modifier ({old_f.is_static} -> {new_f.is_static}).",
                    "details": item,
                }
            )
        elif not old_f.is_final and new_f.is_final:
            item = {**_member_dict(cls_name, old_f), "change": "made_final"}
            changed_fields.append(item)
            breaking.append(
                {
                    "dimension": "jvm_api",
                    "code": "FIELD_MADE_FINAL",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Mutable field {cls_name}.{f_name} became final.",
                    "details": item,
                }
            )

    for f_name in sorted(new_map):
        if f_name not in old_map:
            added_fields.append(_member_dict(cls_name, new_map[f_name]))
