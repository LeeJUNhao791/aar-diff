"""Pure Python standard-library AndroidManifest.xml parser (text XML + binary AXML) and diffing."""

from __future__ import annotations

from dataclasses import dataclass
import re
import struct
from typing import Any
from zipfile import BadZipFile, ZipFile
import xml.etree.ElementTree as ET
from zlib import error as ZlibError

from .errors import MAX_MANIFEST_BYTES, AarDiffError, read_bounded_bytes

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID_PREFIX = f"{{{ANDROID_NS}}}"
COMPONENT_TAGS = {"activity", "activity-alias", "service", "receiver", "provider"}
PERMISSION_TAGS = {"uses-permission", "uses-permission-sdk-23"}

# Android Binary XML chunk constants (androidfw/ResourceTypes.h)
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

AXML_RES_IDS = {
    0x01010003: "name",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
}

_FORBIDDEN_XML_DECL = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


@dataclass(frozen=True)
class ExportedComponent:
    """Component declared with android:exported=\"true\"."""

    component_type: str
    name: str
    raw_name: str


@dataclass(frozen=True)
class ManifestInfo:
    """Normalized manifest summary extracted from XML or binary AXML."""

    present: bool
    format: str  # "xml", "axml", or "absent"
    package: str | None
    min_sdk: int | None
    target_sdk: int | None
    max_sdk: int | None
    permissions: tuple[str, ...]
    exported_components: tuple[ExportedComponent, ...]


def _resolve_component_name(raw_name: str, package: str | None) -> str:
    if not raw_name or not package:
        return raw_name
    if raw_name.startswith("."):
        return f"{package}{raw_name}"
    if "." not in raw_name:
        return f"{package}.{raw_name}"
    return raw_name


def _parse_int_attr(value: Any, attr_name: str, location: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _read_len8(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    if pos >= limit:
        raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML UTF-8 string length.", "AndroidManifest.xml")
    first = data[pos]
    if first & 0x80:
        if pos + 1 >= limit:
            raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML UTF-8 extended length.", "AndroidManifest.xml")
        return ((first & 0x7F) << 8) | data[pos + 1], pos + 2
    return first, pos + 1


def _read_len16(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    if pos + 2 > limit:
        raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML UTF-16 string length.", "AndroidManifest.xml")
    (first,) = struct.unpack_from("<H", data, pos)
    if first & 0x8000:
        if pos + 4 > limit:
            raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML UTF-16 extended length.", "AndroidManifest.xml")
        (second,) = struct.unpack_from("<H", data, pos + 2)
        return ((first & 0x7FFF) << 16) | second, pos + 4
    return first, pos + 2


def _parse_axml_string_pool(data: bytes, offset: int, header_size: int, chunk_size: int) -> list[str]:
    if header_size < 28 or chunk_size < header_size:
        raise AarDiffError("E_INVALID_MANIFEST", "Invalid AXML string pool header.", "AndroidManifest.xml")
    str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<5I", data, offset + 8)
    is_utf8 = bool(flags & 0x0100)
    offsets_pos = offset + header_size
    if offsets_pos + str_count * 4 > offset + chunk_size:
        raise AarDiffError("E_INVALID_MANIFEST", "AXML string offset table exceeds chunk.", "AndroidManifest.xml")

    pool_base = offset + strings_start
    chunk_end = offset + chunk_size
    if pool_base > chunk_end:
        raise AarDiffError("E_INVALID_MANIFEST", "AXML stringsStart exceeds chunk.", "AndroidManifest.xml")

    strings: list[str] = []
    for idx in range(str_count):
        (rel_off,) = struct.unpack_from("<I", data, offsets_pos + idx * 4)
        pos = pool_base + rel_off
        if pos >= chunk_end:
            raise AarDiffError("E_INVALID_MANIFEST", "AXML string offset out of bounds.", "AndroidManifest.xml")
        if is_utf8:
            _char_len, pos = _read_len8(data, pos, chunk_end)
            byte_len, pos = _read_len8(data, pos, chunk_end)
            if pos + byte_len > chunk_end:
                raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML UTF-8 string bytes.", "AndroidManifest.xml")
            strings.append(data[pos : pos + byte_len].decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_len16(data, pos, chunk_end)
            byte_len = char_len * 2
            if pos + byte_len > chunk_end:
                raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML UTF-16 string bytes.", "AndroidManifest.xml")
            strings.append(data[pos : pos + byte_len].decode("utf-16-le", errors="replace"))
    return strings


def _parse_axml_manifest(data: bytes, location: str) -> ManifestInfo:
    if len(data) < 8:
        raise AarDiffError("E_INVALID_MANIFEST", "Truncated binary AndroidManifest.xml.", location)
    root_type, root_hdr, total_size = struct.unpack_from("<HHI", data, 0)
    if root_type != RES_XML_TYPE or root_hdr < 8 or total_size > len(data):
        raise AarDiffError("E_INVALID_MANIFEST", "Invalid binary AXML root header.", location)

    strings: list[str] = []
    resource_map: list[int] = []
    stack: list[str] = []

    package: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    max_sdk: int | None = None
    permissions: set[str] = set()
    exported_components: set[ExportedComponent] = set()

    offset = root_hdr
    while offset + 8 <= total_size:
        ctype, chdr_size, csize = struct.unpack_from("<HHI", data, offset)
        if csize < 8 or offset + csize > total_size:
            raise AarDiffError("E_INVALID_MANIFEST", f"Invalid AXML chunk at offset {offset}.", location)

        if ctype == RES_STRING_POOL_TYPE:
            strings = _parse_axml_string_pool(data, offset, chdr_size, csize)
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            if chdr_size > csize:
                raise AarDiffError("E_INVALID_MANIFEST", "Invalid AXML resource map header.", location)
            count = (csize - chdr_size) // 4
            resource_map = list(struct.unpack_from(f"<{count}I", data, offset + chdr_size))
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            body_pos = offset + chdr_size
            if body_pos + 20 > offset + csize:
                raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML start element.", location)
            _ns_idx, name_idx, attr_start, attr_size, attr_count, _id_i, _cls_i, _sty_i = struct.unpack_from(
                "<IIHHHHHH", data, body_pos
            )
            tag = strings[name_idx] if name_idx < len(strings) else ""
            attrs: dict[str, Any] = {}
            attr_base = body_pos + attr_start
            for idx in range(attr_count):
                apos = attr_base + idx * attr_size
                if attr_size < 20 or apos + 20 > offset + csize:
                    raise AarDiffError("E_INVALID_MANIFEST", "Truncated AXML element attribute.", location)
                _a_ns, a_name, a_raw, _tv_sz, _res0, tv_type, tv_data = struct.unpack_from("<IIIHBBI", data, apos)
                attr_key = strings[a_name] if a_name < len(strings) else ""
                if not attr_key and a_name < len(resource_map):
                    attr_key = AXML_RES_IDS.get(resource_map[a_name], "")
                if not attr_key:
                    continue
                if tv_type == TYPE_STRING and tv_data < len(strings):
                    attr_val: Any = strings[tv_data]
                elif tv_type == TYPE_INT_BOOLEAN:
                    attr_val = "true" if tv_data != 0 else "false"
                elif tv_type == TYPE_INT_DEC:
                    attr_val = tv_data - 0x100000000 if tv_data >= 0x80000000 else tv_data
                elif tv_type == TYPE_INT_HEX:
                    attr_val = tv_data
                elif a_raw != 0xFFFFFFFF and a_raw < len(strings):
                    attr_val = strings[a_raw]
                else:
                    attr_val = None
                attrs[attr_key] = attr_val

            parent = stack[-1] if stack else None
            stack.append(tag)
            if tag == "manifest" and len(stack) == 1:
                pkg = attrs.get("package")
                if isinstance(pkg, str) and pkg.strip():
                    package = pkg.strip()
            elif tag == "uses-sdk" and parent == "manifest":
                if "minSdkVersion" in attrs:
                    min_sdk = _parse_int_attr(attrs["minSdkVersion"], "minSdkVersion", location)
                if "targetSdkVersion" in attrs:
                    target_sdk = _parse_int_attr(attrs["targetSdkVersion"], "targetSdkVersion", location)
                if "maxSdkVersion" in attrs:
                    max_sdk = _parse_int_attr(attrs["maxSdkVersion"], "maxSdkVersion", location)
            elif tag in PERMISSION_TAGS and parent == "manifest":
                perm_name = attrs.get("name")
                if isinstance(perm_name, str) and perm_name.strip():
                    permissions.add(perm_name.strip())
            elif tag in COMPONENT_TAGS and parent == "application":
                exported_val = attrs.get("exported")
                if isinstance(exported_val, str) and exported_val.strip().lower() == "true":
                    raw_name = str(attrs.get("name") or "").strip()
                    if raw_name:
                        exported_components.add(
                            ExportedComponent(
                                component_type=tag,
                                name=_resolve_component_name(raw_name, package),
                                raw_name=raw_name,
                            )
                        )
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()

        offset += csize

    return ManifestInfo(
        present=True,
        format="axml",
        package=package,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        max_sdk=max_sdk,
        permissions=tuple(sorted(permissions)),
        exported_components=tuple(sorted(exported_components, key=lambda c: (c.component_type, c.name))),
    )


def _android_attr(elem: ET.Element, name: str) -> str | None:
    value = elem.get(ANDROID_PREFIX + name)
    if value is not None:
        return value
    return elem.get(name)


def _parse_text_xml_manifest(data: bytes, location: str) -> ManifestInfo:
    if _FORBIDDEN_XML_DECL.search(data):
        raise AarDiffError(
            "E_INVALID_MANIFEST",
            "AndroidManifest.xml contains forbidden DOCTYPE/ENTITY declarations.",
            location,
        )
    text = data.decode("utf-8-sig", errors="strict")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise AarDiffError("E_INVALID_MANIFEST", f"Malformed AndroidManifest.xml: {exc}", location) from exc

    if root.tag != "manifest":
        raise AarDiffError("E_INVALID_MANIFEST", f"Expected <manifest> root element, got <{root.tag}>.", location)

    package = root.get("package")
    package = package.strip() if package and package.strip() else None

    min_sdk: int | None = None
    target_sdk: int | None = None
    max_sdk: int | None = None
    permissions: set[str] = set()
    exported_components: set[ExportedComponent] = set()

    for child in root:
        if child.tag == "uses-sdk":
            min_raw = _android_attr(child, "minSdkVersion")
            target_raw = _android_attr(child, "targetSdkVersion")
            max_raw = _android_attr(child, "maxSdkVersion")
            if min_raw is not None:
                min_sdk = _parse_int_attr(min_raw, "minSdkVersion", location)
            if target_raw is not None:
                target_sdk = _parse_int_attr(target_raw, "targetSdkVersion", location)
            if max_raw is not None:
                max_sdk = _parse_int_attr(max_raw, "maxSdkVersion", location)
        elif child.tag in PERMISSION_TAGS:
            perm = _android_attr(child, "name")
            if perm and perm.strip():
                permissions.add(perm.strip())
        elif child.tag == "application":
            for comp in child:
                if comp.tag not in COMPONENT_TAGS:
                    continue
                exported_raw = _android_attr(comp, "exported")
                if exported_raw is not None and exported_raw.strip().lower() == "true":
                    raw_name = (_android_attr(comp, "name") or "").strip()
                    if raw_name:
                        exported_components.add(
                            ExportedComponent(
                                component_type=comp.tag,
                                name=_resolve_component_name(raw_name, package),
                                raw_name=raw_name,
                            )
                        )

    return ManifestInfo(
        present=True,
        format="xml",
        package=package,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        max_sdk=max_sdk,
        permissions=tuple(sorted(permissions)),
        exported_components=tuple(sorted(exported_components, key=lambda c: (c.component_type, c.name))),
    )


def parse_manifest_bytes(data: bytes, location: str = "AndroidManifest.xml") -> ManifestInfo:
    """Parse either text XML (AAR) or binary AXML (APK) AndroidManifest.xml."""
    if not data:
        raise AarDiffError("E_INVALID_MANIFEST", "AndroidManifest.xml is empty.", location)
    if len(data) >= 8 and struct.unpack_from("<HH", data, 0) == (RES_XML_TYPE, 0x0008):
        return _parse_axml_manifest(data, location)
    try:
        return _parse_text_xml_manifest(data, location)
    except UnicodeDecodeError as exc:
        raise AarDiffError("E_INVALID_MANIFEST", f"Invalid UTF-8 in AndroidManifest.xml: {exc}", location) from exc


def scan_archive_manifest(archive: ZipFile, archive_path: str, archive_type: str) -> ManifestInfo:
    """Extract and parse AndroidManifest.xml from an archive (required for .aar/.apk)."""
    matches = [entry for entry in archive.infolist() if not entry.is_dir() and entry.filename == "AndroidManifest.xml"]
    if len(matches) > 1:
        raise AarDiffError("E_INVALID_ARCHIVE", "Duplicate AndroidManifest.xml entries.", archive_path)
    if not matches:
        if archive_type in ("aar", "apk"):
            raise AarDiffError(
                "E_INVALID_ARCHIVE",
                f"Invalid {archive_type.upper()}: missing AndroidManifest.xml.",
                archive_path,
            )
        return ManifestInfo(
            present=False,
            format="absent",
            package=None,
            min_sdk=None,
            target_sdk=None,
            max_sdk=None,
            permissions=(),
            exported_components=(),
        )

    location = f"{archive_path}!/AndroidManifest.xml"
    try:
        with archive.open(matches[0]) as stream:
            data = read_bounded_bytes(stream, MAX_MANIFEST_BYTES, location, "AndroidManifest.xml")
    except (BadZipFile, EOFError, ZlibError, RuntimeError) as exc:
        raise AarDiffError("E_INVALID_ARCHIVE", f"Corrupt AndroidManifest.xml: {exc}", location) from exc
    return parse_manifest_bytes(data, location)


def diff_manifest(
    old_info: ManifestInfo,
    new_info: ManifestInfo,
    allow_permission_additions: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare permissions, exported=\"true\" components, and SDK version attributes."""
    breaking: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    if not old_info.present or not new_info.present:
        return (
            {
                "status": "not_applicable",
                "note": "AndroidManifest.xml absent in one or both non-Android archives.",
                "old_format": old_info.format,
                "new_format": new_info.format,
                "old_package": old_info.package,
                "new_package": new_info.package,
                "sdk_versions": {
                    "old": {"min_sdk": old_info.min_sdk, "target_sdk": old_info.target_sdk, "max_sdk": old_info.max_sdk},
                    "new": {"min_sdk": new_info.min_sdk, "target_sdk": new_info.target_sdk, "max_sdk": new_info.max_sdk},
                    "min_sdk_increased": False,
                    "target_sdk_shifted": False,
                },
                "added_permissions": [],
                "removed_permissions": [],
                "added_exported_components": [],
                "removed_exported_components": [],
            },
            breaking,
            warnings,
        )

    old_perms = set(old_info.permissions)
    new_perms = set(new_info.permissions)
    added_permissions = sorted(new_perms - old_perms)
    removed_permissions = sorted(old_perms - new_perms)

    for perm in added_permissions:
        if allow_permission_additions:
            warnings.append(
                {
                    "dimension": "manifest",
                    "code": "ADDED_PERMISSION_ALLOWED",
                    "subject": perm,
                    "message": f"Manifest added <uses-permission> {perm} (allowed by --allow-permission-additions).",
                    "details": {"permission": perm, "allowed": True},
                }
            )
        else:
            breaking.append(
                {
                    "dimension": "manifest",
                    "code": "ADDED_PERMISSION",
                    "subject": perm,
                    "message": f"Manifest added new <uses-permission> {perm}.",
                    "details": {"permission": perm},
                }
            )

    old_exported = {(c.component_type, c.name): c for c in old_info.exported_components}
    new_exported = {(c.component_type, c.name): c for c in new_info.exported_components}
    added_exported: list[dict[str, str]] = []
    removed_exported: list[dict[str, str]] = []

    for key in sorted(new_exported.keys() - old_exported.keys()):
        comp = new_exported[key]
        item = {"type": comp.component_type, "name": comp.name, "raw_name": comp.raw_name}
        added_exported.append(item)
        breaking.append(
            {
                "dimension": "manifest",
                "code": "ADDED_EXPORTED_COMPONENT",
                "subject": f"{comp.component_type}:{comp.name}",
                "message": f"Manifest added exported=\"true\" {comp.component_type} {comp.name}.",
                "details": item,
            }
        )

    for key in sorted(old_exported.keys() - new_exported.keys()):
        comp = old_exported[key]
        removed_exported.append({"type": comp.component_type, "name": comp.name, "raw_name": comp.raw_name})

    min_sdk_increased = (
        old_info.min_sdk is not None
        and new_info.min_sdk is not None
        and new_info.min_sdk > old_info.min_sdk
    )
    if min_sdk_increased:
        breaking.append(
            {
                "dimension": "manifest",
                "code": "MIN_SDK_INCREASED",
                "subject": "minSdkVersion",
                "message": f"minSdkVersion increased from {old_info.min_sdk} to {new_info.min_sdk}.",
                "details": {"old": old_info.min_sdk, "new": new_info.min_sdk},
            }
        )
    elif old_info.min_sdk is None and new_info.min_sdk is not None:
        warnings.append(
            {
                "dimension": "manifest",
                "code": "MIN_SDK_ADDED",
                "subject": "minSdkVersion",
                "message": f"minSdkVersion newly declared as {new_info.min_sdk}.",
                "details": {"old": None, "new": new_info.min_sdk},
            }
        )

    target_sdk_shifted = old_info.target_sdk != new_info.target_sdk
    if target_sdk_shifted:
        warnings.append(
            {
                "dimension": "manifest",
                "code": "TARGET_SDK_SHIFTED",
                "subject": "targetSdkVersion",
                "message": f"targetSdkVersion shifted from {old_info.target_sdk} to {new_info.target_sdk}.",
                "details": {"old": old_info.target_sdk, "new": new_info.target_sdk},
            }
        )

    has_breaking = bool(breaking)
    manifest_report = {
        "status": "breaking" if has_breaking else "compatible",
        "old_format": old_info.format,
        "new_format": new_info.format,
        "old_package": old_info.package,
        "new_package": new_info.package,
        "sdk_versions": {
            "old": {"min_sdk": old_info.min_sdk, "target_sdk": old_info.target_sdk, "max_sdk": old_info.max_sdk},
            "new": {"min_sdk": new_info.min_sdk, "target_sdk": new_info.target_sdk, "max_sdk": new_info.max_sdk},
            "min_sdk_increased": min_sdk_increased,
            "target_sdk_shifted": target_sdk_shifted,
        },
        "added_permissions": added_permissions,
        "removed_permissions": removed_permissions,
        "added_exported_components": added_exported,
        "removed_exported_components": removed_exported,
    }
    return manifest_report, breaking, warnings
