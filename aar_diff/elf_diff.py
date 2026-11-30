"""Pure Python standard-library ELF64/ELF32 parser for JNI symbol and 16 KB page alignment diffs."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Any
from zipfile import BadZipFile, ZipFile
from zlib import error as ZlibError

from .errors import MAX_ENTRY_BYTES, AarDiffError, read_bounded_bytes

PAGE_SIZE_16KB = 16 * 1024

ELF_ABIS: dict[str, tuple[int, int]] = {
    "armeabi-v7a": (1, 40),
    "arm64-v8a": (2, 183),
    "x86": (1, 3),
    "x86_64": (2, 62),
    "riscv64": (2, 243),
}
ABI_BY_ELF: dict[tuple[int, int], str] = {spec: abi for abi, spec in ELF_ABIS.items()}

ET_DYN = 3
PT_LOAD = 1
SHT_STRTAB = 3
SHT_DYNSYM = 11

STB_GLOBAL = 1
STB_WEAK = 2
STT_NOTYPE = 0
STT_FUNC = 2
STV_DEFAULT = 0
STV_PROTECTED = 3


@dataclass(frozen=True)
class LoadSegment:
    """Single ELF PT_LOAD program header summary."""

    index: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int
    align: int
    aligned_16kb: bool | None


@dataclass(frozen=True)
class ExportedSymbol:
    """Exported dynamic function or JNI symbol."""

    name: str
    binding: str
    sym_type: str
    is_jni: bool


@dataclass(frozen=True)
class ElfLibraryInfo:
    """Parsed native shared library metadata."""

    entry: str
    abi: str
    library_name: str
    elf_class: int
    endian: str
    machine: int
    detected_abi: str | None
    load_segments: tuple[LoadSegment, ...]
    min_pt_load_align: int
    aligned_16kb: bool | None
    alignment_issues: tuple[dict[str, Any], ...]
    section_headers_present: bool
    exported_symbols: tuple[ExportedSymbol, ...]

    @property
    def is_elf64(self) -> bool:
        return self.elf_class == 2

    @property
    def jni_symbol_names(self) -> set[str]:
        return {sym.name for sym in self.exported_symbols if sym.is_jni}

    @property
    def non_jni_symbol_names(self) -> set[str]:
        return {sym.name for sym in self.exported_symbols if not sym.is_jni}


def is_jni_symbol(name: str) -> bool:
    return name == "JNI_OnLoad" or name.startswith("Java_")


def _structs_for(ei_class: int, endian: str) -> tuple[struct.Struct, struct.Struct, struct.Struct, struct.Struct]:
    if ei_class == 2:
        return (
            struct.Struct(endian + "16sHHIQQQIHHHHHH"),  # Ehdr64 (64B)
            struct.Struct(endian + "IIQQQQQQ"),        # Phdr64 (56B)
            struct.Struct(endian + "IIQQQQIIQQ"),      # Shdr64 (64B)
            struct.Struct(endian + "IBBHQQ"),          # Sym64  (24B)
        )
    return (
        struct.Struct(endian + "16sHHIIIIIHHHHHH"),      # Ehdr32 (52B)
        struct.Struct(endian + "IIIIIIII"),            # Phdr32 (32B)
        struct.Struct(endian + "IIIIIIIIII"),          # Shdr32 (40B)
        struct.Struct(endian + "IIIBBH"),              # Sym32  (16B)
    )


def _read_cstr(strtab: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(strtab):
        return ""
    end = strtab.find(b"\x00", offset)
    raw = strtab[offset:] if end == -1 else strtab[offset:end]
    return raw.decode("utf-8", errors="replace")


def parse_elf_bytes(
    data: bytes,
    entry: str,
    abi: str,
    library_name: str,
) -> ElfLibraryInfo:
    """Parse an ELF32/ELF64 shared object (.so) from bytes."""
    size = len(data)
    if size < 52 or data[:4] != b"\x7fELF":
        raise AarDiffError("E_INVALID_ELF", "Not a valid ELF shared object (missing \\x7fELF magic).", entry)

    ei_class = data[4]
    ei_data = data[5]
    ei_version = data[6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        raise AarDiffError("E_INVALID_ELF", "Unsupported ELF class, endianness, or version.", entry)

    endian = "<" if ei_data == 1 else ">"
    ehdr_s, phdr_s, shdr_s, sym_s = _structs_for(ei_class, endian)
    if size < ehdr_s.size:
        raise AarDiffError("E_INVALID_ELF", "Truncated ELF header.", entry)

    (
        _ident,
        e_type,
        e_machine,
        e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = ehdr_s.unpack_from(data, 0)

    if e_version != 1 or e_type != ET_DYN or e_ehsize != ehdr_s.size:
        raise AarDiffError("E_INVALID_ELF", "Expected an ET_DYN ELF shared object.", entry)

    if e_phnum == 0 or e_phnum >= 0xFFFF or e_phentsize != phdr_s.size:
        raise AarDiffError("E_INVALID_ELF", "Missing or unsupported ELF program header table.", entry)
    if e_phoff < e_ehsize or e_phoff + e_phnum * e_phentsize > size:
        raise AarDiffError("E_INVALID_ELF", "ELF program header table exceeds file bounds.", entry)

    load_segments: list[LoadSegment] = []
    alignment_issues: list[dict[str, Any]] = []
    for index in range(e_phnum):
        fields = phdr_s.unpack_from(data, e_phoff + index * e_phentsize)
        if ei_class == 2:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = fields
        else:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, p_align = fields
        if p_type != PT_LOAD:
            continue
        if p_filesz > p_memsz or p_offset + p_filesz > size:
            raise AarDiffError(
                "E_INVALID_ELF",
                f"PT_LOAD segment {index} has out-of-range file bounds.",
                entry,
            )
        seg_aligned: bool | None = None
        if ei_class == 2:
            power_of_two = p_align > 0 and (p_align & (p_align - 1)) == 0
            congruent = power_of_two and ((p_offset - p_vaddr) % p_align == 0)
            seg_aligned = p_align >= PAGE_SIZE_16KB and congruent
            if not seg_aligned:
                alignment_issues.append(
                    {
                        "segment_index": index,
                        "p_align": p_align,
                        "p_offset": p_offset,
                        "p_vaddr": p_vaddr,
                        "required_align": PAGE_SIZE_16KB,
                    }
                )
        load_segments.append(
            LoadSegment(
                index=index,
                flags=p_flags,
                offset=p_offset,
                vaddr=p_vaddr,
                filesz=p_filesz,
                memsz=p_memsz,
                align=p_align,
                aligned_16kb=seg_aligned,
            )
        )

    if not load_segments:
        raise AarDiffError("E_INVALID_ELF", "ELF shared object contains no PT_LOAD segments.", entry)

    min_align = min(seg.align for seg in load_segments)
    aligned_16kb: bool | None = (not alignment_issues) if ei_class == 2 else None

    exported_symbols: list[ExportedSymbol] = []
    section_headers_present = e_shoff > 0 and e_shnum > 0
    if section_headers_present:
        if e_shnum >= 0xFF00 or e_shentsize < shdr_s.size or e_shoff + e_shnum * e_shentsize > size:
            raise AarDiffError("E_INVALID_ELF", "ELF section header table exceeds file bounds.", entry)
        sections = [
            shdr_s.unpack_from(data, e_shoff + idx * e_shentsize)
            for idx in range(e_shnum)
        ]
        seen_names: set[tuple[str, str]] = set()
        for sec in sections:
            _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, _align, sh_entsize = sec
            if sh_type != SHT_DYNSYM:
                continue
            if sh_link >= len(sections):
                raise AarDiffError("E_INVALID_ELF", "SHT_DYNSYM sh_link points past section table.", entry)
            str_sec = sections[sh_link]
            if str_sec[1] != SHT_STRTAB:
                raise AarDiffError("E_INVALID_ELF", "SHT_DYNSYM sh_link does not reference a string table.", entry)
            str_off, str_size = str_sec[4], str_sec[5]
            if sh_offset + sh_size > size or str_off + str_size > size:
                raise AarDiffError("E_INVALID_ELF", ".dynsym or .dynstr section exceeds file bounds.", entry)

            entsize = sh_entsize if sh_entsize >= sym_s.size else sym_s.size
            if entsize == 0:
                continue
            dynstr = data[str_off : str_off + str_size]
            sym_count = sh_size // entsize
            for sym_idx in range(sym_count):
                sym_fields = sym_s.unpack_from(data, sh_offset + sym_idx * entsize)
                if ei_class == 2:
                    st_name, st_info, st_other, st_shndx, _st_val, _st_sz = sym_fields
                else:
                    st_name, _st_val, _st_sz, st_info, st_other, st_shndx = sym_fields
                if st_shndx == 0 or st_name == 0:
                    continue
                bind = st_info >> 4
                sym_type = st_info & 0x0F
                vis = st_other & 0x03
                if bind not in (STB_GLOBAL, STB_WEAK) or vis not in (STV_DEFAULT, STV_PROTECTED):
                    continue
                name = _read_cstr(dynstr, st_name)
                if not name:
                    continue
                if sym_type == STT_FUNC or (sym_type == STT_NOTYPE and is_jni_symbol(name)):
                    binding_str = "GLOBAL" if bind == STB_GLOBAL else "WEAK"
                    type_str = "FUNC" if sym_type == STT_FUNC else "NOTYPE"
                    dedup_key = (name, binding_str)
                    if dedup_key not in seen_names:
                        seen_names.add(dedup_key)
                        exported_symbols.append(
                            ExportedSymbol(
                                name=name,
                                binding=binding_str,
                                sym_type=type_str,
                                is_jni=is_jni_symbol(name),
                            )
                        )

    exported_symbols.sort(key=lambda sym: (not sym.is_jni, sym.name, sym.binding))
    return ElfLibraryInfo(
        entry=entry,
        abi=abi,
        library_name=library_name,
        elf_class=ei_class,
        endian="little" if ei_data == 1 else "big",
        machine=e_machine,
        detected_abi=ABI_BY_ELF.get((ei_class, e_machine)),
        load_segments=tuple(load_segments),
        min_pt_load_align=min_align,
        aligned_16kb=aligned_16kb,
        alignment_issues=tuple(alignment_issues),
        section_headers_present=section_headers_present,
        exported_symbols=tuple(exported_symbols),
    )


def scan_archive_elf(archive: ZipFile, archive_path: str) -> dict[tuple[str, str], ElfLibraryInfo]:
    """Scan all jni/<abi>/*.so or lib/<abi>/*.so entries from an AAR or APK archive."""
    libraries: dict[tuple[str, str], ElfLibraryInfo] = {}
    for entry in sorted(archive.infolist(), key=lambda item: item.filename):
        if entry.is_dir():
            continue
        parts = entry.filename.split("/")
        if len(parts) != 3 or parts[0] not in ("jni", "lib") or not parts[2].endswith(".so"):
            continue
        abi, lib_name = parts[1], parts[2]
        location = f"{archive_path}!/{entry.filename}"
        try:
            with archive.open(entry) as stream:
                raw = read_bounded_bytes(stream, MAX_ENTRY_BYTES, location, ".so library")
        except (BadZipFile, EOFError, ZlibError, RuntimeError) as exc:
            raise AarDiffError("E_INVALID_ARCHIVE", f"Corrupt native library {entry.filename}: {exc}", location) from exc
        info = parse_elf_bytes(raw, entry.filename, abi, lib_name)
        key = (abi, lib_name)
        if key in libraries:
            raise AarDiffError("E_INVALID_ARCHIVE", f"Duplicate native library for {abi}/{lib_name}.", location)
        libraries[key] = info
    return libraries


def _serialize_lib_jni(lib: ElfLibraryInfo) -> dict[str, Any]:
    return {
        "entry": lib.entry,
        "abi": lib.abi,
        "library": lib.library_name,
        "detected_abi": lib.detected_abi,
        "elf_class": 64 if lib.is_elf64 else 32,
        "section_headers_present": lib.section_headers_present,
        "jni_symbols": sorted(lib.jni_symbol_names),
        "exported_function_count": len(lib.exported_symbols),
    }


def _serialize_lib_page(lib: ElfLibraryInfo) -> dict[str, Any]:
    return {
        "entry": lib.entry,
        "abi": lib.abi,
        "library": lib.library_name,
        "elf_class": 64 if lib.is_elf64 else 32,
        "min_pt_load_align": lib.min_pt_load_align,
        "pt_load_count": len(lib.load_segments),
        "aligned_16kb": lib.aligned_16kb,
        "alignment_issues": list(lib.alignment_issues),
    }


def diff_native_and_page_size(
    old_libs: dict[tuple[str, str], ElfLibraryInfo],
    new_libs: dict[tuple[str, str], ElfLibraryInfo],
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare native ABIs, JNI symbols, and 16 KB ELF64 alignment between old and new archives."""
    breaking: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    if not old_libs and not new_libs:
        empty_jni = {
            "status": "not_applicable",
            "note": "No native .so libraries present in either archive.",
            "old_abis": [],
            "new_abis": [],
            "removed_abis": [],
            "added_abis": [],
            "removed_libraries": [],
            "added_libraries": [],
            "removed_jni_symbols": [],
            "added_jni_symbols": [],
            "removed_exported_symbols": [],
            "added_exported_symbols": [],
            "abi_mismatches": [],
            "libraries": {"old": [], "new": []},
        }
        empty_page = {
            "status": "not_applicable",
            "note": "No native .so libraries present in either archive.",
            "page_size_bytes": PAGE_SIZE_16KB,
            "regressions": [],
            "new_unaligned_libraries": [],
            "preexisting_unaligned": [],
            "improved_libraries": [],
            "libraries": {"old": [], "new": []},
        }
        return empty_jni, empty_page, breaking, warnings

    old_abis = sorted({abi for abi, _ in old_libs})
    new_abis = sorted({abi for abi, _ in new_libs})
    removed_abis = sorted(set(old_abis) - set(new_abis))
    added_abis = sorted(set(new_abis) - set(old_abis))

    for abi in removed_abis:
        affected = sorted(lib for a, lib in old_libs if a == abi)
        breaking.append(
            {
                "dimension": "native_jni",
                "code": "REMOVED_ABI",
                "subject": abi,
                "message": f"Native ABI {abi} was removed (affected: {', '.join(affected)}).",
                "details": {"abi": abi, "libraries": affected},
            }
        )

    removed_libraries: list[dict[str, Any]] = []
    added_libraries: list[dict[str, Any]] = []
    removed_jni_symbols: list[dict[str, Any]] = []
    added_jni_symbols: list[dict[str, Any]] = []
    removed_exported_symbols: list[dict[str, Any]] = []
    added_exported_symbols: list[dict[str, Any]] = []
    abi_mismatches: list[dict[str, Any]] = []

    regressions: list[dict[str, Any]] = []
    new_unaligned_libraries: list[dict[str, Any]] = []
    preexisting_unaligned: list[dict[str, Any]] = []
    improved_libraries: list[dict[str, Any]] = []

    for key in sorted(new_libs):
        lib = new_libs[key]
        if lib.abi in ELF_ABIS and lib.detected_abi != lib.abi:
            item = {
                "entry": lib.entry,
                "expected_abi": lib.abi,
                "detected_abi": lib.detected_abi,
                "elf_class": lib.elf_class,
                "machine": lib.machine,
            }
            abi_mismatches.append(item)
            breaking.append(
                {
                    "dimension": "native_jni",
                    "code": "ABI_MISMATCH",
                    "subject": lib.entry,
                    "message": (
                        f"{lib.entry} declares ABI {lib.abi} by path, "
                        f"but ELF header identifies {lib.detected_abi or f'machine={lib.machine}'}."
                    ),
                    "details": item,
                }
            )

    for key in sorted(old_libs):
        abi, lib_name = key
        old_lib = old_libs[key]
        if key not in new_libs:
            item = {"abi": abi, "library": lib_name, "entry": old_lib.entry}
            removed_libraries.append(item)
            if abi not in removed_abis:
                breaking.append(
                    {
                        "dimension": "native_jni",
                        "code": "REMOVED_NATIVE_LIBRARY",
                        "subject": f"{abi}/{lib_name}",
                        "message": f"Native library {lib_name} for ABI {abi} was removed.",
                        "details": item,
                    }
                )
            continue

        new_lib = new_libs[key]
        old_jni = old_lib.jni_symbol_names
        new_jni = new_lib.jni_symbol_names
        for sym_name in sorted(old_jni - new_jni):
            item = {"abi": abi, "library": lib_name, "symbol": sym_name}
            removed_jni_symbols.append(item)
            breaking.append(
                {
                    "dimension": "native_jni",
                    "code": "REMOVED_JNI_SYMBOL",
                    "subject": f"{abi}/{lib_name}:{sym_name}",
                    "message": f"Exported JNI symbol {sym_name} was removed from {abi}/{lib_name}.",
                    "details": item,
                }
            )
        for sym_name in sorted(new_jni - old_jni):
            added_jni_symbols.append({"abi": abi, "library": lib_name, "symbol": sym_name})

        old_other = old_lib.non_jni_symbol_names
        new_other = new_lib.non_jni_symbol_names
        for sym_name in sorted(old_other - new_other):
            item = {"abi": abi, "library": lib_name, "symbol": sym_name}
            removed_exported_symbols.append(item)
            warnings.append(
                {
                    "dimension": "native_jni",
                    "code": "REMOVED_EXPORTED_SYMBOL",
                    "subject": f"{abi}/{lib_name}:{sym_name}",
                    "message": f"Non-JNI exported function {sym_name} was removed from {abi}/{lib_name}.",
                    "details": item,
                }
            )
        for sym_name in sorted(new_other - old_other):
            added_exported_symbols.append({"abi": abi, "library": lib_name, "symbol": sym_name})

        # 16 KB page-size alignment checks on 64-bit libraries
        if old_lib.is_elf64 and new_lib.is_elf64:
            if old_lib.aligned_16kb and not new_lib.aligned_16kb:
                item = {
                    "abi": abi,
                    "library": lib_name,
                    "entry": new_lib.entry,
                    "old_min_align": old_lib.min_pt_load_align,
                    "new_min_align": new_lib.min_pt_load_align,
                    "issues": list(new_lib.alignment_issues),
                }
                regressions.append(item)
                breaking.append(
                    {
                        "dimension": "page_size_16kb",
                        "code": "PAGE_SIZE_16KB_REGRESSION",
                        "subject": f"{abi}/{lib_name}",
                        "message": (
                            f"16 KB alignment regression in {abi}/{lib_name}: "
                            f"PT_LOAD p_align regressed {old_lib.min_pt_load_align} -> {new_lib.min_pt_load_align}."
                        ),
                        "details": item,
                    }
                )
            elif not old_lib.aligned_16kb and not new_lib.aligned_16kb:
                item = {
                    "abi": abi,
                    "library": lib_name,
                    "entry": new_lib.entry,
                    "old_min_align": old_lib.min_pt_load_align,
                    "new_min_align": new_lib.min_pt_load_align,
                    "issues": list(new_lib.alignment_issues),
                }
                preexisting_unaligned.append(item)
                warnings.append(
                    {
                        "dimension": "page_size_16kb",
                        "code": "PREEXISTING_UNALIGNED_64BIT_SO",
                        "subject": f"{abi}/{lib_name}",
                        "message": (
                            f"64-bit library {abi}/{lib_name} remains unaligned for 16 KB pages "
                            f"(p_align={new_lib.min_pt_load_align} in both old and new)."
                        ),
                        "details": item,
                    }
                )
            elif not old_lib.aligned_16kb and new_lib.aligned_16kb:
                improved_libraries.append(
                    {
                        "abi": abi,
                        "library": lib_name,
                        "entry": new_lib.entry,
                        "old_min_align": old_lib.min_pt_load_align,
                        "new_min_align": new_lib.min_pt_load_align,
                    }
                )
        elif not old_lib.is_elf64 and new_lib.is_elf64 and not new_lib.aligned_16kb:
            item = {
                "abi": abi,
                "library": lib_name,
                "entry": new_lib.entry,
                "new_min_align": new_lib.min_pt_load_align,
                "issues": list(new_lib.alignment_issues),
            }
            new_unaligned_libraries.append(item)
            breaking.append(
                {
                    "dimension": "page_size_16kb",
                    "code": "NEW_UNALIGNED_64BIT_SO",
                    "subject": f"{abi}/{lib_name}",
                    "message": (
                        f"Newly 64-bit library {abi}/{lib_name} has PT_LOAD p_align "
                        f"{new_lib.min_pt_load_align} (< 16384)."
                    ),
                    "details": item,
                }
            )

    for key in sorted(new_libs):
        if key in old_libs:
            continue
        abi, lib_name = key
        new_lib = new_libs[key]
        added_libraries.append({"abi": abi, "library": lib_name, "entry": new_lib.entry})
        if new_lib.is_elf64 and not new_lib.aligned_16kb:
            item = {
                "abi": abi,
                "library": lib_name,
                "entry": new_lib.entry,
                "new_min_align": new_lib.min_pt_load_align,
                "issues": list(new_lib.alignment_issues),
            }
            new_unaligned_libraries.append(item)
            breaking.append(
                {
                    "dimension": "page_size_16kb",
                    "code": "NEW_UNALIGNED_64BIT_SO",
                    "subject": f"{abi}/{lib_name}",
                    "message": (
                        f"Newly introduced 64-bit library {abi}/{lib_name} has PT_LOAD p_align "
                        f"{new_lib.min_pt_load_align} (< 16384)."
                    ),
                    "details": item,
                }
            )

    jni_breaking = any(item["dimension"] == "native_jni" for item in breaking)
    page_breaking = any(item["dimension"] == "page_size_16kb" for item in breaking)
    any_64bit = any(lib.is_elf64 for lib in old_libs.values()) or any(lib.is_elf64 for lib in new_libs.values())

    native_jni_report = {
        "status": "breaking" if jni_breaking else "compatible",
        "old_abis": old_abis,
        "new_abis": new_abis,
        "removed_abis": removed_abis,
        "added_abis": added_abis,
        "removed_libraries": removed_libraries,
        "added_libraries": added_libraries,
        "removed_jni_symbols": removed_jni_symbols,
        "added_jni_symbols": added_jni_symbols,
        "removed_exported_symbols": removed_exported_symbols,
        "added_exported_symbols": added_exported_symbols,
        "abi_mismatches": abi_mismatches,
        "libraries": {
            "old": [_serialize_lib_jni(old_libs[k]) for k in sorted(old_libs)],
            "new": [_serialize_lib_jni(new_libs[k]) for k in sorted(new_libs)],
        },
    }

    page_size_report = {
        "status": ("breaking" if page_breaking else "compatible") if any_64bit else "not_applicable",
        "note": None if any_64bit else "No 64-bit (ELF64) shared libraries present in either archive.",
        "page_size_bytes": PAGE_SIZE_16KB,
        "regressions": regressions,
        "new_unaligned_libraries": new_unaligned_libraries,
        "preexisting_unaligned": preexisting_unaligned,
        "improved_libraries": improved_libraries,
        "libraries": {
            "old": [_serialize_lib_page(old_libs[k]) for k in sorted(old_libs) if old_libs[k].is_elf64],
            "new": [_serialize_lib_page(new_libs[k]) for k in sorted(new_libs) if new_libs[k].is_elf64],
        },
    }

    return native_jni_report, page_size_report, breaking, warnings
