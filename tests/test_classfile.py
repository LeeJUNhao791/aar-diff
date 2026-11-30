"""Unit tests for pure-Python JVM .class bytecode parsing and API diffing."""

from __future__ import annotations

import unittest

from aar_diff.classfile import (
    ACC_ABSTRACT,
    ACC_FINAL,
    ACC_INTERFACE,
    ACC_PRIVATE,
    ACC_PROTECTED,
    ACC_PUBLIC,
    ACC_STATIC,
    ACC_SYNTHETIC,
    JvmScanResult,
    diff_jvm_api,
    parse_class_bytes,
)
from aar_diff.errors import AarDiffError
from tests.fixtures import build_class_bytes


class ClassFileParserTest(unittest.TestCase):
    def test_parses_class_with_two_slot_long_constant_and_filters_visibility(self) -> None:
        raw = build_class_bytes(
            "com/example/Sdk",
            super_name="java/lang/Object",
            interfaces=("java/io/Closeable",),
            access_flags=ACC_PUBLIC | 0x0020,
            fields=(
                ("SDK_VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),
                ("internalTag", "Ljava/lang/String;", ACC_PROTECTED),
                ("secretKey", "Ljava/lang/String;", ACC_PRIVATE),
                ("synthField", "I", ACC_PUBLIC | ACC_SYNTHETIC),
            ),
            methods=(
                ("<init>", "()V", ACC_PUBLIC),
                ("<clinit>", "()V", ACC_STATIC),
                ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
                ("onHook", "()V", ACC_PROTECTED),
                ("helper", "()V", ACC_PRIVATE),
                ("bridge", "()V", ACC_PUBLIC | ACC_SYNTHETIC),
            ),
            include_long_constant=True,
        )
        cls = parse_class_bytes(raw, "classes.jar!/com/example/Sdk.class")
        self.assertEqual(cls.name, "com/example/Sdk")
        self.assertEqual(cls.super_name, "java/lang/Object")
        self.assertEqual(cls.interfaces, ("java/io/Closeable",))
        self.assertEqual(cls.visibility, "public")
        self.assertEqual([f.name for f in cls.fields], ["SDK_VERSION", "internalTag"])
        self.assertEqual([(m.name, m.descriptor) for m in cls.methods], [
            ("<init>", "()V"),
            ("scan", "(Ljava/lang/String;)I"),
            ("onHook", "()V"),
        ])

    def test_rejects_corrupt_magic_and_truncated_bytes(self) -> None:
        with self.assertRaises(AarDiffError) as ctx:
            parse_class_bytes(b"NOTCLASS", "broken.class")
        self.assertEqual(ctx.exception.code, "E_INVALID_CLASSFILE")

        valid = build_class_bytes("com/example/Sdk")
        with self.assertRaises(AarDiffError) as ctx2:
            parse_class_bytes(valid[:15], "truncated.class")
        self.assertEqual(ctx2.exception.code, "E_INVALID_CLASSFILE")


class JvmApiDiffTest(unittest.TestCase):
    def _scan(self, classes: list[tuple[str, bytes]]) -> JvmScanResult:
        parsed = {}
        for name, data in classes:
            info = parse_class_bytes(data, name)
            parsed[info.name] = info
        return JvmScanResult(classes=parsed, sources=["classes.jar"], dex_files=[])

    def test_additive_public_class_and_method_is_compatible(self) -> None:
        old_cls = build_class_bytes(
            "com/example/Sdk",
            methods=(("<init>", "()V", ACC_PUBLIC), ("init", "()Z", ACC_PUBLIC)),
        )
        new_cls = build_class_bytes(
            "com/example/Sdk",
            methods=(
                ("<init>", "()V", ACC_PUBLIC),
                ("init", "()Z", ACC_PUBLIC),
                ("init", "(Ljava/lang/String;)Z", ACC_PUBLIC),
            ),
            fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
        )
        extra_cls = build_class_bytes("com/example/Config", methods=(("<init>", "()V", ACC_PUBLIC),))
        report, breaking, _ = diff_jvm_api(
            self._scan([("Sdk.class", old_cls)]),
            self._scan([("Sdk.class", new_cls), ("Config.class", extra_cls)]),
        )
        self.assertEqual(report["status"], "compatible")
        self.assertEqual(breaking, [])
        self.assertEqual(report["added_classes"], ["com/example/Config"])
        self.assertEqual(len(report["added_methods"]), 1)
        self.assertEqual(len(report["added_fields"]), 1)

    def test_detects_removed_method_signature_change_and_field_type_change(self) -> None:
        old_cls = build_class_bytes(
            "com/example/Sdk",
            fields=(("timeout", "I", ACC_PUBLIC), ("tag", "Ljava/lang/String;", ACC_PROTECTED)),
            methods=(
                ("init", "()V", ACC_PUBLIC),
                ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
                ("reset", "()V", ACC_PROTECTED),
            ),
        )
        new_cls = build_class_bytes(
            "com/example/Sdk",
            fields=(("timeout", "J", ACC_PUBLIC),),
            methods=(
                ("init", "()V", ACC_PUBLIC),
                ("scan", "(Ljava/lang/String;Z)I", ACC_PUBLIC),
            ),
        )
        report, breaking, _ = diff_jvm_api(
            self._scan([("Sdk.class", old_cls)]),
            self._scan([("Sdk.class", new_cls)]),
        )
        self.assertEqual(report["status"], "breaking")
        codes = {item["code"] for item in breaking}
        self.assertIn("METHOD_SIGNATURE_CHANGED", codes)
        self.assertIn("REMOVED_PUBLIC_METHOD", codes)
        self.assertIn("FIELD_TYPE_CHANGED", codes)
        self.assertIn("REMOVED_PUBLIC_FIELD", codes)

    def test_detects_interface_abstract_method_addition_and_removed_class(self) -> None:
        old_iface = build_class_bytes(
            "com/example/Callback",
            access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
            methods=(("onResult", "(I)V", ACC_PUBLIC | ACC_ABSTRACT),),
        )
        new_iface = build_class_bytes(
            "com/example/Callback",
            access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
            methods=(
                ("onResult", "(I)V", ACC_PUBLIC | ACC_ABSTRACT),
                ("onError", "(Ljava/lang/String;)V", ACC_PUBLIC | ACC_ABSTRACT),
            ),
        )
        old_helper = build_class_bytes("com/example/OldHelper")
        report, breaking, _ = diff_jvm_api(
            self._scan([("Callback.class", old_iface), ("OldHelper.class", old_helper)]),
            self._scan([("Callback.class", new_iface)]),
        )
        codes = {item["code"] for item in breaking}
        self.assertEqual(report["status"], "breaking")
        self.assertIn("INTERFACE_ABSTRACT_METHOD_ADDED", codes)
        self.assertIn("REMOVED_PUBLIC_CLASS", codes)
