"""End-to-end CLI and 4-dimensional diff acceptance tests using synthetic archives."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from aar_diff.classfile import ACC_FINAL, ACC_PUBLIC, ACC_STATIC
from tests.fixtures import (
    build_archive,
    build_axml_manifest,
    build_class_bytes,
    build_elf_so,
    build_jar_bytes,
    build_manifest_xml,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _baseline_aar(path: Path) -> None:
    sdk_cls = build_class_bytes(
        "com/example/Sdk",
        fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
        methods=(
            ("<init>", "()V", ACC_PUBLIC),
            ("init", "()Z", ACC_PUBLIC),
            ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
        ),
    )
    so_arm64 = build_elf_so(
        is_64=True,
        machine=183,
        p_align=16384,
        symbols=(
            ("JNI_OnLoad", 1, 2, 0, 1),
            ("Java_com_example_Sdk_init", 1, 2, 0, 1),
            ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
        ),
    )
    manifest = build_manifest_xml(
        package="com.example.sdk",
        min_sdk=24,
        target_sdk=35,
        permissions=("android.permission.INTERNET",),
        components=(("service", ".WorkerService", "false"),),
    )
    build_archive(
        path,
        {
            "AndroidManifest.xml": manifest,
            "classes.jar": build_jar_bytes({"com/example/Sdk.class": sdk_cls}),
            "jni/arm64-v8a/libdevice.so": so_arm64,
        },
    )


class CliAndDiffIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aar_diff_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", "-m", "aar_diff", *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )

    def test_1_identical_and_additive_upgrade_exits_0_and_writes_reports(self) -> None:
        old_aar = self.tmp / "old.aar"
        new_aar = self.tmp / "new.aar"
        out_dir = self.tmp / "report-dir"
        _baseline_aar(old_aar)

        sdk_new = build_class_bytes(
            "com/example/Sdk",
            fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
            methods=(
                ("<init>", "()V", ACC_PUBLIC),
                ("init", "()Z", ACC_PUBLIC),
                ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
                ("scanV2", "(Ljava/lang/String;I)I", ACC_PUBLIC),
            ),
        )
        helper_new = build_class_bytes("com/example/Helper", methods=(("<init>", "()V", ACC_PUBLIC),))
        so_arm64_new = build_elf_so(
            is_64=True,
            machine=183,
            p_align=16384,
            symbols=(
                ("JNI_OnLoad", 1, 2, 0, 1),
                ("Java_com_example_Sdk_init", 1, 2, 0, 1),
                ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
                ("Java_com_example_Sdk_scanV2", 1, 2, 0, 1),
            ),
        )
        manifest_new = build_manifest_xml(
            package="com.example.sdk",
            min_sdk=24,
            target_sdk=35,
            permissions=("android.permission.INTERNET",),
            components=(("service", ".WorkerService", "false"),),
        )
        build_archive(
            new_aar,
            {
                "AndroidManifest.xml": manifest_new,
                "classes.jar": build_jar_bytes(
                    {"com/example/Sdk.class": sdk_new, "com/example/Helper.class": helper_new}
                ),
                "jni/arm64-v8a/libdevice.so": so_arm64_new,
            },
        )

        old_hash = hashlib.sha256(old_aar.read_bytes()).hexdigest()
        res_stdout = self._run_cli(str(old_aar), str(new_aar))
        self.assertEqual(res_stdout.returncode, 0, res_stdout.stderr)
        self.assertEqual(res_stdout.stderr, "")

        res_out = self._run_cli(str(old_aar), str(new_aar), "--out", str(out_dir))
        self.assertEqual(res_out.returncode, 0, res_out.stderr)
        self.assertEqual(res_stdout.stdout, res_out.stdout)

        report_json = (out_dir / "report.json").read_text(encoding="utf-8")
        report_md = (out_dir / "report.md").read_text(encoding="utf-8")
        self.assertEqual(report_json, res_out.stdout)

        parsed = json.loads(report_json)
        self.assertEqual(parsed["status"], "compatible")
        self.assertEqual(parsed["exit_code"], 0)
        self.assertEqual(parsed["summary"]["breaking_count"], 0)
        self.assertGreater(parsed["summary"]["additive_count"], 0)
        self.assertIn("COMPATIBLE", report_md)
        self.assertIn("Static binary diff only", report_md)
        self.assertEqual(old_hash, hashlib.sha256(old_aar.read_bytes()).hexdigest())

    def test_2_removed_public_java_method_exits_1(self) -> None:
        old_aar = self.tmp / "old.aar"
        new_aar = self.tmp / "new.aar"
        _baseline_aar(old_aar)

        sdk_new = build_class_bytes(
            "com/example/Sdk",
            fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
            methods=(("<init>", "()V", ACC_PUBLIC), ("init", "()Z", ACC_PUBLIC)),
        )
        so_arm64 = build_elf_so(
            is_64=True,
            machine=183,
            p_align=16384,
            symbols=(
                ("JNI_OnLoad", 1, 2, 0, 1),
                ("Java_com_example_Sdk_init", 1, 2, 0, 1),
                ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
            ),
        )
        manifest = build_manifest_xml(
            package="com.example.sdk",
            min_sdk=24,
            target_sdk=35,
            permissions=("android.permission.INTERNET",),
            components=(("service", ".WorkerService", "false"),),
        )
        build_archive(
            new_aar,
            {
                "AndroidManifest.xml": manifest,
                "classes.jar": build_jar_bytes({"com/example/Sdk.class": sdk_new}),
                "jni/arm64-v8a/libdevice.so": so_arm64,
            },
        )
        res = self._run_cli(str(old_aar), str(new_aar))
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "breaking")
        self.assertEqual(data["summary"]["dimensions"]["jvm_api"], "breaking")
        self.assertEqual(data["breaking_changes"][0]["code"], "REMOVED_PUBLIC_METHOD")

    def test_3_missing_jni_symbol_exits_1(self) -> None:
        old_aar = self.tmp / "old.aar"
        new_aar = self.tmp / "new.aar"
        _baseline_aar(old_aar)

        sdk_cls = build_class_bytes(
            "com/example/Sdk",
            fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
            methods=(
                ("<init>", "()V", ACC_PUBLIC),
                ("init", "()Z", ACC_PUBLIC),
                ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
            ),
        )
        so_missing_jni = build_elf_so(
            is_64=True,
            machine=183,
            p_align=16384,
            symbols=(("JNI_OnLoad", 1, 2, 0, 1), ("Java_com_example_Sdk_init", 1, 2, 0, 1)),
        )
        manifest = build_manifest_xml(
            package="com.example.sdk",
            min_sdk=24,
            target_sdk=35,
            permissions=("android.permission.INTERNET",),
            components=(("service", ".WorkerService", "false"),),
        )
        build_archive(
            new_aar,
            {
                "AndroidManifest.xml": manifest,
                "classes.jar": build_jar_bytes({"com/example/Sdk.class": sdk_cls}),
                "jni/arm64-v8a/libdevice.so": so_missing_jni,
            },
        )
        res = self._run_cli(str(old_aar), str(new_aar))
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["summary"]["dimensions"]["native_jni"], "breaking")
        self.assertEqual(data["breaking_changes"][0]["code"], "REMOVED_JNI_SYMBOL")
        self.assertIn("Java_com_example_Sdk_scan", data["breaking_changes"][0]["subject"])

    def test_4_16kb_alignment_regression_exits_1(self) -> None:
        old_aar = self.tmp / "old.aar"
        new_aar = self.tmp / "new.aar"
        _baseline_aar(old_aar)

        sdk_cls = build_class_bytes(
            "com/example/Sdk",
            fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
            methods=(
                ("<init>", "()V", ACC_PUBLIC),
                ("init", "()Z", ACC_PUBLIC),
                ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
            ),
        )
        so_4kb = build_elf_so(
            is_64=True,
            machine=183,
            p_align=4096,
            symbols=(
                ("JNI_OnLoad", 1, 2, 0, 1),
                ("Java_com_example_Sdk_init", 1, 2, 0, 1),
                ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
            ),
        )
        manifest = build_manifest_xml(
            package="com.example.sdk",
            min_sdk=24,
            target_sdk=35,
            permissions=("android.permission.INTERNET",),
            components=(("service", ".WorkerService", "false"),),
        )
        build_archive(
            new_aar,
            {
                "AndroidManifest.xml": manifest,
                "classes.jar": build_jar_bytes({"com/example/Sdk.class": sdk_cls}),
                "jni/arm64-v8a/libdevice.so": so_4kb,
            },
        )
        res = self._run_cli(str(old_aar), str(new_aar))
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(data["summary"]["dimensions"]["page_size_16kb"], "breaking")
        self.assertEqual(data["breaking_changes"][0]["code"], "PAGE_SIZE_16KB_REGRESSION")

    def test_5_silent_access_fine_location_addition_exits_1_unless_allowed(self) -> None:
        old_aar = self.tmp / "old.aar"
        new_aar = self.tmp / "new.aar"
        _baseline_aar(old_aar)

        sdk_cls = build_class_bytes(
            "com/example/Sdk",
            fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
            methods=(
                ("<init>", "()V", ACC_PUBLIC),
                ("init", "()Z", ACC_PUBLIC),
                ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
            ),
        )
        so_arm64 = build_elf_so(
            is_64=True,
            machine=183,
            p_align=16384,
            symbols=(
                ("JNI_OnLoad", 1, 2, 0, 1),
                ("Java_com_example_Sdk_init", 1, 2, 0, 1),
                ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
            ),
        )
        manifest = build_manifest_xml(
            package="com.example.sdk",
            min_sdk=24,
            target_sdk=35,
            permissions=("android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"),
            components=(("service", ".WorkerService", "false"),),
        )
        build_archive(
            new_aar,
            {
                "AndroidManifest.xml": manifest,
                "classes.jar": build_jar_bytes({"com/example/Sdk.class": sdk_cls}),
                "jni/arm64-v8a/libdevice.so": so_arm64,
            },
        )
        res_blocked = self._run_cli(str(old_aar), str(new_aar))
        self.assertEqual(res_blocked.returncode, 1)
        data = json.loads(res_blocked.stdout)
        self.assertEqual(data["summary"]["dimensions"]["manifest"], "breaking")
        self.assertEqual(data["breaking_changes"][0]["code"], "ADDED_PERMISSION")
        self.assertEqual(data["breaking_changes"][0]["subject"], "android.permission.ACCESS_FINE_LOCATION")

        res_allowed = self._run_cli(str(old_aar), str(new_aar), "--allow-permission-additions")
        self.assertEqual(res_allowed.returncode, 0)
        allowed_data = json.loads(res_allowed.stdout)
        self.assertEqual(allowed_data["status"], "compatible")
        self.assertEqual(allowed_data["warnings"][0]["code"], "ADDED_PERMISSION_ALLOWED")

    def test_6_corrupt_zip_missing_file_and_existing_out_refusal_exit_2(self) -> None:
        old_aar = self.tmp / "old.aar"
        _baseline_aar(old_aar)
        corrupt_aar = self.tmp / "corrupt.aar"
        corrupt_aar.write_bytes(b"not a zip archive")

        out_never = self.tmp / "should_not_exist"
        res_corrupt = self._run_cli(str(old_aar), str(corrupt_aar), "--out", str(out_never))
        self.assertEqual(res_corrupt.returncode, 2)
        self.assertEqual(res_corrupt.stdout, "")
        self.assertFalse(out_never.exists())
        err = json.loads(res_corrupt.stderr)
        self.assertEqual(err["status"], "invalid")
        self.assertEqual(err["error"]["code"], "E_INVALID_ARCHIVE")

        existing_dir = self.tmp / "existing_out"
        existing_dir.mkdir()
        sentinel = existing_dir / "keep.txt"
        sentinel.write_text("untouched", encoding="utf-8")
        res_exists = self._run_cli(str(old_aar), str(old_aar), "--out", str(existing_dir))
        self.assertEqual(res_exists.returncode, 2)
        self.assertEqual(res_exists.stdout, "")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "untouched")
        self.assertEqual(json.loads(res_exists.stderr)["error"]["code"], "E_OUTPUT_EXISTS")

    def test_apk_with_dex_note_and_axml_graceful_audit(self) -> None:
        old_apk = self.tmp / "old.apk"
        new_apk = self.tmp / "new.apk"
        so = build_elf_so(is_64=True, machine=183, p_align=16384, symbols=(("JNI_OnLoad", 1, 2, 0, 1),))
        build_archive(
            old_apk,
            {
                "AndroidManifest.xml": build_axml_manifest(min_sdk=24, target_sdk=35),
                "classes.dex": b"dex\n035\x00" + b"\x00" * 32,
                "lib/arm64-v8a/libdevice.so": so,
            },
        )
        build_archive(
            new_apk,
            {
                "AndroidManifest.xml": build_axml_manifest(min_sdk=24, target_sdk=35),
                "classes.dex": b"dex\n035\x00" + b"\x00" * 32,
                "lib/arm64-v8a/libdevice.so": so,
            },
        )
        res = self._run_cli(str(old_apk), str(new_apk))
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["summary"]["dimensions"]["jvm_api"], "not_applicable")
        self.assertIn("DEX bytecode", data["dimensions"]["jvm_api"]["note"])
        self.assertEqual(data["summary"]["dimensions"]["page_size_16kb"], "compatible")
        self.assertEqual(data["dimensions"]["manifest"]["old_format"], "axml")

    def test_jar_only_exported_component_min_sdk_and_traversal_rejection(self) -> None:
        old_jar = self.tmp / "old.jar"
        new_jar = self.tmp / "new.jar"
        c_old = build_class_bytes("com/example/Api", methods=(("run", "()V", ACC_PUBLIC),))
        c_new = build_class_bytes("com/example/Api", methods=(("run", "()V", ACC_PUBLIC), ("run", "(I)V", ACC_PUBLIC)))
        old_jar.write_bytes(build_jar_bytes({"com/example/Api.class": c_old}))
        new_jar.write_bytes(build_jar_bytes({"com/example/Api.class": c_new}))

        res_jar = self._run_cli(str(old_jar), str(new_jar))
        self.assertEqual(res_jar.returncode, 0, res_jar.stderr)
        jar_data = json.loads(res_jar.stdout)
        self.assertEqual(jar_data["summary"]["dimensions"]["jvm_api"], "compatible")
        self.assertEqual(jar_data["summary"]["dimensions"]["manifest"], "not_applicable")
        self.assertEqual(jar_data["summary"]["dimensions"]["native_jni"], "not_applicable")

        # Test exported="true" component and minSdk bump via CLI
        old_aar = self.tmp / "m_old.aar"
        new_aar = self.tmp / "m_new.aar"
        _baseline_aar(old_aar)
        build_archive(
            new_aar,
            {
                "AndroidManifest.xml": build_manifest_xml(
                    package="com.example.sdk",
                    min_sdk=26,
                    target_sdk=35,
                    permissions=("android.permission.INTERNET",),
                    components=(("service", ".WorkerService", "true"),),
                ),
            },
        )
        res_m = self._run_cli(str(old_aar), str(new_aar))
        self.assertEqual(res_m.returncode, 1)
        m_codes = {item["code"] for item in json.loads(res_m.stdout)["breaking_changes"]}
        self.assertIn("ADDED_EXPORTED_COMPONENT", m_codes)
        self.assertIn("MIN_SDK_INCREASED", m_codes)

        # Path traversal zip entry rejected with exit 2
        evil_aar = self.tmp / "evil.aar"
        build_archive(
            evil_aar,
            {
                "AndroidManifest.xml": build_manifest_xml(),
                "../escape.txt": b"bad",
            },
        )
        res_evil = self._run_cli(str(old_aar), str(evil_aar))
        self.assertEqual(res_evil.returncode, 2)
        self.assertEqual(json.loads(res_evil.stderr)["error"]["code"], "E_INVALID_ARCHIVE")

    def test_version_flag_matches_package_and_default_tool_version(self) -> None:
        import inspect
        import aar_diff
        from aar_diff.diff import compare_archives

        res = self._run_cli("--version")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), f"aar-diff {aar_diff.__version__}")
        self.assertEqual(aar_diff.__version__, "0.1.0")
        default_ver = inspect.signature(compare_archives).parameters["tool_version"].default
        self.assertEqual(default_ver, aar_diff.__version__)
