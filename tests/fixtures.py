"""Pure-Python synthetic archive, JVM .class, ELF .so, and AXML builders for unit tests.

All generated archives and binaries in this module are synthetic test fixtures;
they do not represent compiled Android Gradle builds or real device artifacts.
"""

from __future__ import annotations

import io
import struct
from typing import Iterable
from zipfile import ZIP_DEFLATED, ZipFile


def build_class_bytes(
    name: str,
    *,
    super_name: str | None = "java/lang/Object",
    interfaces: Iterable[str] = (),
    access_flags: int = 0x0021,  # ACC_PUBLIC | ACC_SUPER
    fields: Iterable[tuple[str, str, int]] = (),
    methods: Iterable[tuple[str, str, int]] = (),
    major_version: int = 61,
    include_long_constant: bool = False,
) -> bytes:
    """Build a minimal spec-valid JVM .class byte buffer."""
    cp_entries: list[bytes] = []

    def add_utf8(text: str) -> int:
        encoded = text.encode("utf-8")
        cp_entries.append(struct.pack(">BH", 1, len(encoded)) + encoded)
        return len(cp_entries)

    def add_class(internal_name: str) -> int:
        utf8_idx = add_utf8(internal_name)
        cp_entries.append(struct.pack(">BH", 7, utf8_idx))
        return len(cp_entries)

    if include_long_constant:
        # Tag 5 (CONSTANT_Long) occupies two constant-pool indices per JVMS §4.4.5.
        cp_entries.append(struct.pack(">Bq", 5, 1234567890123))
        cp_entries.append(b"")  # placeholder slot

    this_idx = add_class(name)
    super_idx = add_class(super_name) if super_name is not None else 0
    iface_indices = [add_class(iface) for iface in interfaces]

    field_records: list[tuple[int, int, int]] = []
    for f_name, f_desc, f_flags in fields:
        field_records.append((f_flags, add_utf8(f_name), add_utf8(f_desc)))

    method_records: list[tuple[int, int, int]] = []
    for m_name, m_desc, m_flags in methods:
        method_records.append((m_flags, add_utf8(m_name), add_utf8(m_desc)))

    out = bytearray()
    out += b"\xca\xfe\xba\xbe"
    out += struct.pack(">HHH", 0, major_version, len(cp_entries) + 1)
    for entry in cp_entries:
        out += entry

    out += struct.pack(">HHHH", access_flags, this_idx, super_idx, len(iface_indices))
    for iface_idx in iface_indices:
        out += struct.pack(">H", iface_idx)

    out += struct.pack(">H", len(field_records))
    for f_flags, f_name_idx, f_desc_idx in field_records:
        out += struct.pack(">HHHH", f_flags, f_name_idx, f_desc_idx, 0)

    out += struct.pack(">H", len(method_records))
    for m_flags, m_name_idx, m_desc_idx in method_records:
        out += struct.pack(">HHHH", m_flags, m_name_idx, m_desc_idx, 0)

    out += struct.pack(">H", 0)  # class attributes_count
    return bytes(out)


def build_jar_bytes(classes: dict[str, bytes], extra_entries: dict[str, bytes] | None = None) -> bytes:
    """Pack compiled .class byte buffers into an in-memory JAR zip."""
    buf = io.BytesIO()
    with ZipFile(buf, "w", compression=ZIP_DEFLATED) as zf:
        for entry_name, data in classes.items():
            zf.writestr(entry_name, data)
        if extra_entries:
            for entry_name, data in extra_entries.items():
                zf.writestr(entry_name, data)
    return buf.getvalue()


def build_elf_so(
    *,
    is_64: bool = True,
    machine: int | None = None,
    p_align: int = 16384,
    p_offset_override: int | None = None,
    p_vaddr: int = 0,
    symbols: Iterable[tuple[str, int, int, int, int]] = (),
) -> bytes:
    """Build a minimal spec-valid ELF64/ELF32 shared object (.so) with PT_LOAD and .dynsym/.dynstr.

    Each symbol tuple is (name, binding, sym_type, visibility, shndx):
      binding: 1=GLOBAL, 2=WEAK, 0=LOCAL
      sym_type: 2=STT_FUNC, 0=STT_NOTYPE, 1=STT_OBJECT
      visibility: 0=STV_DEFAULT, 2=STV_HIDDEN
      shndx: 1=defined, 0=SHN_UNDEF
    """
    if machine is None:
        machine = 183 if is_64 else 40  # EM_AARCH64 or EM_ARM

    ehsize = 64 if is_64 else 52
    phentsize = 56 if is_64 else 32
    shentsize = 64 if is_64 else 40
    syment_size = 24 if is_64 else 16

    dynstr = bytearray(b"\x00")
    sym_records = [b"\x00" * syment_size]
    for name, bind, sym_type, vis, shndx in symbols:
        name_off = len(dynstr)
        dynstr += name.encode("utf-8") + b"\x00"
        st_info = ((bind & 0x0F) << 4) | (sym_type & 0x0F)
        st_other = vis & 0x03
        if is_64:
            sym_records.append(struct.pack("<IBBHQQ", name_off, st_info, st_other, shndx, 0x1000, 16))
        else:
            sym_records.append(struct.pack("<IIIBBH", name_off, 0x1000, 16, st_info, st_other, shndx))

    dynsym_bytes = b"".join(sym_records)
    phoff = ehsize
    dynstr_off = phoff + phentsize
    dynsym_off = (dynstr_off + len(dynstr) + 7) & ~7
    shoff = (dynsym_off + len(dynsym_bytes) + 7) & ~7
    total_size = shoff + 4 * shentsize

    buf = bytearray(total_size)
    # ELF identification
    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = 2 if is_64 else 1
    e_ident[5] = 1  # little-endian
    e_ident[6] = 1  # EV_CURRENT

    if is_64:
        struct.pack_into(
            "<16sHHIQQQIHHHHHH",
            buf,
            0,
            bytes(e_ident),
            3,  # ET_DYN
            machine,
            1,  # EV_CURRENT
            0,
            phoff,
            shoff,
            0,
            ehsize,
            phentsize,
            1,  # e_phnum
            shentsize,
            4,  # e_shnum
            0,
        )
        load_off = 0 if p_offset_override is None else p_offset_override
        filesz = total_size - load_off if load_off < total_size else 0
        struct.pack_into(
            "<IIQQQQQQ",
            buf,
            phoff,
            1,          # PT_LOAD
            5,          # PF_R | PF_X
            load_off,
            p_vaddr,
            p_vaddr,
            filesz,
            max(filesz, 1),
            p_align,
        )
    else:
        struct.pack_into(
            "<16sHHIIIIIHHHHHH",
            buf,
            0,
            bytes(e_ident),
            3,
            machine,
            1,
            0,
            phoff,
            shoff,
            0,
            ehsize,
            phentsize,
            1,
            shentsize,
            4,
            0,
        )
        load_off = 0 if p_offset_override is None else p_offset_override
        filesz = total_size - load_off if load_off < total_size else 0
        struct.pack_into(
            "<IIIIIIII",
            buf,
            phoff,
            1,          # PT_LOAD
            load_off,
            p_vaddr,
            p_vaddr,
            filesz,
            max(filesz, 1),
            5,          # PF_R | PF_X
            p_align,
        )

    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[dynsym_off : dynsym_off + len(dynsym_bytes)] = dynsym_bytes

    def write_shdr(idx: int, sh_type: int, sh_offset: int, sh_size: int, sh_link: int, sh_entsize: int) -> None:
        pos = shoff + idx * shentsize
        if is_64:
            struct.pack_into("<IIQQQQIIQQ", buf, pos, 0, sh_type, 2, 0, sh_offset, sh_size, sh_link, 0, 8, sh_entsize)
        else:
            struct.pack_into("<IIIIIIIIII", buf, pos, 0, sh_type, 2, 0, sh_offset, sh_size, sh_link, 0, 4, sh_entsize)

    write_shdr(0, 0, 0, 0, 0, 0)                            # SHT_NULL
    write_shdr(1, 1, 0, 0, 0, 0)                            # SHT_PROGBITS
    write_shdr(2, 3, dynstr_off, len(dynstr), 0, 0)         # SHT_STRTAB (.dynstr)
    write_shdr(3, 11, dynsym_off, len(dynsym_bytes), 2, syment_size)  # SHT_DYNSYM (.dynsym)
    return bytes(buf)


def build_manifest_xml(
    *,
    package: str = "com.example.sdk",
    min_sdk: int | None = 24,
    target_sdk: int | None = 35,
    permissions: Iterable[str] = (),
    components: Iterable[tuple[str, str, str | None]] = (),
) -> bytes:
    """Build a text AndroidManifest.xml document."""
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">',
    ]
    sdk_attrs: list[str] = []
    if min_sdk is not None:
        sdk_attrs.append(f'android:minSdkVersion="{min_sdk}"')
    if target_sdk is not None:
        sdk_attrs.append(f'android:targetSdkVersion="{target_sdk}"')
    if sdk_attrs:
        lines.append(f"    <uses-sdk {' '.join(sdk_attrs)} />")
    for perm in permissions:
        lines.append(f'    <uses-permission android:name="{perm}" />')
    lines.append("    <application>")
    for comp_type, comp_name, exported in components:
        exp_attr = f' android:exported="{exported}"' if exported is not None else ""
        lines.append(f'        <{comp_type} android:name="{comp_name}"{exp_attr} />')
    lines.append("    </application>")
    lines.append("</manifest>")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_axml_manifest(
    *,
    package: str = "com.example.app",
    min_sdk: int | None = 24,
    target_sdk: int | None = 35,
    permissions: Iterable[str] = (),
    components: Iterable[tuple[str, str, bool | None]] = (),
    utf8_pool: bool = False,
) -> bytes:
    """Build a synthetic compiled Android binary XML (AXML) AndroidManifest.xml."""
    strings: list[str] = []
    str_to_idx: dict[str, int] = {}

    def intern(text: str) -> int:
        if text not in str_to_idx:
            str_to_idx[text] = len(strings)
            strings.append(text)
        return str_to_idx[text]

    android_ns = "http://schemas.android.com/apk/res/android"
    intern(android_ns)
    for key in ("manifest", "package", "uses-sdk", "minSdkVersion", "targetSdkVersion", "uses-permission", "name", "application", "exported"):
        intern(key)
    intern(package)
    for perm in permissions:
        intern(perm)
    for comp_type, comp_name, _ in components:
        intern(comp_type)
        intern(comp_name)

    # Encode string pool chunk (0x0001)
    offsets: list[int] = []
    pool_data = bytearray()
    for text in strings:
        offsets.append(len(pool_data))
        if utf8_pool:
            raw = text.encode("utf-8")
            pool_data.append(len(text) & 0x7F)
            pool_data.append(len(raw) & 0x7F)
            pool_data += raw + b"\x00"
        else:
            raw = text.encode("utf-16-le")
            pool_data += struct.pack("<H", len(text)) + raw + b"\x00\x00"
    while len(pool_data) % 4:
        pool_data.append(0)

    sp_hdr_size = 28
    strings_start = sp_hdr_size + 4 * len(strings)
    sp_size = strings_start + len(pool_data)
    sp_flags = 0x0100 if utf8_pool else 0
    sp_chunk = bytearray(struct.pack("<HHIIIIII", 0x0001, sp_hdr_size, sp_size, len(strings), 0, sp_flags, strings_start, 0))
    for off in offsets:
        sp_chunk += struct.pack("<I", off)
    sp_chunk += pool_data

    chunks = bytearray(sp_chunk)

    def start_elem(tag: str, attrs: list[tuple[int, str, int, int]]) -> None:
        # attr tuple: (ns_idx, attr_name, tv_type, tv_data)
        attr_bytes = bytearray()
        for ns_idx, attr_name, tv_type, tv_data in attrs:
            a_name_idx = intern(attr_name)
            a_raw = tv_data if tv_type == 0x03 else 0xFFFFFFFF
            attr_bytes += struct.pack("<IIIHBBI", ns_idx, a_name_idx, a_raw, 8, 0, tv_type, tv_data)
        hdr_size = 16
        body = struct.pack("<IIHHHHHH", 0xFFFFFFFF, intern(tag), 20, 20, len(attrs), 0, 0, 0) + attr_bytes
        chunks.extend(struct.pack("<HHIII", 0x0102, hdr_size, hdr_size + len(body), 1, 0xFFFFFFFF))
        chunks.extend(body)

    def end_elem(tag: str) -> None:
        hdr_size = 16
        body = struct.pack("<II", 0xFFFFFFFF, intern(tag))
        chunks.extend(struct.pack("<HHIII", 0x0103, hdr_size, hdr_size + len(body), 1, 0xFFFFFFFF))
        chunks.extend(body)

    ns_idx = intern(android_ns)
    start_elem("manifest", [(0xFFFFFFFF, "package", 0x03, intern(package))])

    sdk_attrs: list[tuple[int, str, int, int]] = []
    if min_sdk is not None:
        sdk_attrs.append((ns_idx, "minSdkVersion", 0x10, min_sdk))
    if target_sdk is not None:
        sdk_attrs.append((ns_idx, "targetSdkVersion", 0x10, target_sdk))
    if sdk_attrs:
        start_elem("uses-sdk", sdk_attrs)
        end_elem("uses-sdk")

    for perm in permissions:
        start_elem("uses-permission", [(ns_idx, "name", 0x03, intern(perm))])
        end_elem("uses-permission")

    start_elem("application", [])
    for comp_type, comp_name, exported in components:
        comp_attrs: list[tuple[int, str, int, int]] = [(ns_idx, "name", 0x03, intern(comp_name))]
        if exported is not None:
            comp_attrs.append((ns_idx, "exported", 0x12, 0xFFFFFFFF if exported else 0))
        start_elem(comp_type, comp_attrs)
        end_elem(comp_type)
    end_elem("application")
    end_elem("manifest")

    total_size = 8 + len(chunks)
    return struct.pack("<HHI", 0x0003, 0x0008, total_size) + bytes(chunks)


def build_archive(path, entries: dict[str, bytes]) -> None:
    """Write a synthetic .aar/.apk/.jar zip archive to path."""
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
