"""Unit tests for pure-Python ELF64/ELF32 symbol and 16 KB alignment diffing."""

from __future__ import annotations

import unittest

from aar_diff.elf_diff import diff_native_and_page_size, parse_elf_bytes
from aar_diff.errors import AarDiffError
from tests.fixtures import build_elf_so


class ElfParserAndDiffTest(unittest.TestCase):
    def test_parses_elf64_dynsym_and_filters_hidden_or_undefined_symbols(self) -> None:
        raw = build_elf_so(
            is_64=True,
            machine=183,
            p_align=16384,
            symbols=(
                ("JNI_OnLoad", 1, 2, 0, 1),
                ("Java_com_example_Sdk_init", 1, 2, 0, 1),
                ("Java_com_example_Sdk_scan", 2, 2, 0, 1),  # WEAK GLOBAL FUNC
                ("sdk_c_api", 1, 2, 0, 1),
                ("hidden_fn", 1, 2, 2, 1),  # STV_HIDDEN
                ("local_fn", 0, 2, 0, 1),   # STB_LOCAL
                ("malloc", 1, 2, 0, 0),     # SHN_UNDEF
            ),
        )
        info = parse_elf_bytes(raw, "jni/arm64-v8a/libdevice.so", "arm64-v8a", "libdevice.so")
        self.assertTrue(info.is_elf64)
        self.assertTrue(info.aligned_16kb)
        self.assertEqual(info.detected_abi, "arm64-v8a")
        self.assertEqual(
            info.jni_symbol_names,
            {"JNI_OnLoad", "Java_com_example_Sdk_init", "Java_com_example_Sdk_scan"},
        )
        self.assertEqual(info.non_jni_symbol_names, {"sdk_c_api"})

    def test_rejects_corrupt_elf_and_incongruent_16kb_segment(self) -> None:
        with self.assertRaises(AarDiffError) as ctx:
            parse_elf_bytes(b"NOTELF" * 20, "jni/arm64-v8a/broken.so", "arm64-v8a", "broken.so")
        self.assertEqual(ctx.exception.code, "E_INVALID_ELF")

        # p_align=16384, p_offset=0, p_vaddr=4096 -> (0 - 4096) % 16384 != 0
        incongruent = build_elf_so(is_64=True, machine=183, p_align=16384, p_vaddr=4096)
        info = parse_elf_bytes(incongruent, "jni/arm64-v8a/libbad.so", "arm64-v8a", "libbad.so")
        self.assertFalse(info.aligned_16kb)
        self.assertEqual(len(info.alignment_issues), 1)

    def test_detects_16kb_regression_and_missing_jni_symbol(self) -> None:
        old_so = parse_elf_bytes(
            build_elf_so(
                is_64=True,
                machine=183,
                p_align=16384,
                symbols=(
                    ("JNI_OnLoad", 1, 2, 0, 1),
                    ("Java_com_example_Sdk_init", 1, 2, 0, 1),
                    ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
                ),
            ),
            "jni/arm64-v8a/libdevice.so",
            "arm64-v8a",
            "libdevice.so",
        )
        new_so = parse_elf_bytes(
            build_elf_so(
                is_64=True,
                machine=183,
                p_align=4096,
                symbols=(
                    ("JNI_OnLoad", 1, 2, 0, 1),
                    ("Java_com_example_Sdk_init", 1, 2, 0, 1),
                ),
            ),
            "jni/arm64-v8a/libdevice.so",
            "arm64-v8a",
            "libdevice.so",
        )
        jni_rep, page_rep, breaking, _ = diff_native_and_page_size(
            {("arm64-v8a", "libdevice.so"): old_so},
            {("arm64-v8a", "libdevice.so"): new_so},
        )
        self.assertEqual(jni_rep["status"], "breaking")
        self.assertEqual(page_rep["status"], "breaking")
        codes = {item["code"] for item in breaking}
        self.assertIn("REMOVED_JNI_SYMBOL", codes)
        self.assertIn("PAGE_SIZE_16KB_REGRESSION", codes)

    def test_preexisting_4kb_alignment_is_warning_while_new_unaligned_is_breaking(self) -> None:
        old_4k = parse_elf_bytes(
            build_elf_so(is_64=True, machine=183, p_align=4096, symbols=(("JNI_OnLoad", 1, 2, 0, 1),)),
            "jni/arm64-v8a/liblegacy.so",
            "arm64-v8a",
            "liblegacy.so",
        )
        new_4k = parse_elf_bytes(
            build_elf_so(is_64=True, machine=183, p_align=4096, symbols=(("JNI_OnLoad", 1, 2, 0, 1),)),
            "jni/arm64-v8a/liblegacy.so",
            "arm64-v8a",
            "liblegacy.so",
        )
        _, page_rep, breaking, warnings = diff_native_and_page_size(
            {("arm64-v8a", "liblegacy.so"): old_4k},
            {("arm64-v8a", "liblegacy.so"): new_4k},
        )
        self.assertEqual(page_rep["status"], "compatible")
        self.assertEqual(breaking, [])
        self.assertEqual(warnings[0]["code"], "PREEXISTING_UNALIGNED_64BIT_SO")

        brand_new_4k = parse_elf_bytes(
            build_elf_so(is_64=True, machine=62, p_align=4096, symbols=(("JNI_OnLoad", 1, 2, 0, 1),)),
            "jni/x86_64/libextra.so",
            "x86_64",
            "libextra.so",
        )
        _, page_rep2, breaking2, _ = diff_native_and_page_size(
            {("arm64-v8a", "liblegacy.so"): old_4k},
            {("arm64-v8a", "liblegacy.so"): new_4k, ("x86_64", "libextra.so"): brand_new_4k},
        )
        self.assertEqual(page_rep2["status"], "breaking")
        self.assertEqual([item["code"] for item in breaking2], ["NEW_UNALIGNED_64BIT_SO"])

    def test_elf32_only_marks_16kb_not_applicable_and_detects_removed_abi(self) -> None:
        old_arm32 = parse_elf_bytes(
            build_elf_so(is_64=False, machine=40, p_align=4096, symbols=(("JNI_OnLoad", 1, 2, 0, 1),)),
            "jni/armeabi-v7a/libdevice.so",
            "armeabi-v7a",
            "libdevice.so",
        )
        old_arm64 = parse_elf_bytes(
            build_elf_so(is_64=True, machine=183, p_align=16384, symbols=(("JNI_OnLoad", 1, 2, 0, 1),)),
            "jni/arm64-v8a/libdevice.so",
            "arm64-v8a",
            "libdevice.so",
        )
        # Compare 32-bit only -> page_size_16kb is not_applicable
        jni_32, page_32, breaking_32, _ = diff_native_and_page_size(
            {("armeabi-v7a", "libdevice.so"): old_arm32},
            {("armeabi-v7a", "libdevice.so"): old_arm32},
        )
        self.assertEqual(jni_32["status"], "compatible")
        self.assertEqual(page_32["status"], "not_applicable")
        self.assertEqual(breaking_32, [])

        # Remove arm64-v8a ABI -> REMOVED_ABI breaking
        jni_rem, _, breaking_rem, _ = diff_native_and_page_size(
            {("armeabi-v7a", "libdevice.so"): old_arm32, ("arm64-v8a", "libdevice.so"): old_arm64},
            {("armeabi-v7a", "libdevice.so"): old_arm32},
        )
        self.assertEqual(jni_rem["status"], "breaking")
        self.assertEqual([item["code"] for item in breaking_rem], ["REMOVED_ABI"])
