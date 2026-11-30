"""Unit tests for text XML and binary AXML AndroidManifest.xml parsing and diffing."""

from __future__ import annotations

import unittest

from aar_diff.errors import AarDiffError
from aar_diff.manifest_diff import diff_manifest, parse_manifest_bytes
from tests.fixtures import build_axml_manifest, build_manifest_xml


class ManifestDiffTest(unittest.TestCase):
    def test_parses_text_xml_and_detects_permission_exported_and_min_sdk(self) -> None:
        old_xml = build_manifest_xml(
            package="com.example.sdk",
            min_sdk=24,
            target_sdk=34,
            permissions=("android.permission.INTERNET",),
            components=(("service", ".SyncService", "false"),),
        )
        new_xml = build_manifest_xml(
            package="com.example.sdk",
            min_sdk=26,
            target_sdk=35,
            permissions=("android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"),
            components=(("service", ".SyncService", "true"),),
        )
        old_info = parse_manifest_bytes(old_xml)
        new_info = parse_manifest_bytes(new_xml)
        report, breaking, warnings = diff_manifest(old_info, new_info, allow_permission_additions=False)
        self.assertEqual(report["status"], "breaking")
        codes = {item["code"] for item in breaking}
        self.assertEqual(codes, {"ADDED_PERMISSION", "ADDED_EXPORTED_COMPONENT", "MIN_SDK_INCREASED"})
        self.assertEqual(warnings[0]["code"], "TARGET_SDK_SHIFTED")

    def test_allow_permission_additions_downgrades_permission_to_warning(self) -> None:
        old_xml = build_manifest_xml(min_sdk=24, target_sdk=35, permissions=("android.permission.INTERNET",))
        new_xml = build_manifest_xml(
            min_sdk=24,
            target_sdk=35,
            permissions=("android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"),
        )
        report, breaking, warnings = diff_manifest(
            parse_manifest_bytes(old_xml),
            parse_manifest_bytes(new_xml),
            allow_permission_additions=True,
        )
        self.assertEqual(report["status"], "compatible")
        self.assertEqual(breaking, [])
        self.assertEqual([w["code"] for w in warnings], ["ADDED_PERMISSION_ALLOWED"])

    def test_parses_binary_axml_utf16_and_utf8_pools(self) -> None:
        for utf8_pool in (False, True):
            with self.subTest(utf8_pool=utf8_pool):
                old_axml = build_axml_manifest(
                    package="com.example.app",
                    min_sdk=24,
                    target_sdk=35,
                    permissions=("android.permission.INTERNET",),
                    components=(("activity", ".MainActivity", True), ("receiver", ".InternalReceiver", False)),
                    utf8_pool=utf8_pool,
                )
                info = parse_manifest_bytes(old_axml, "AndroidManifest.xml")
                self.assertEqual(info.format, "axml")
                self.assertEqual(info.package, "com.example.app")
                self.assertEqual(info.min_sdk, 24)
                self.assertEqual(info.target_sdk, 35)
                self.assertEqual(info.permissions, ("android.permission.INTERNET",))
                self.assertEqual([(c.component_type, c.name) for c in info.exported_components], [
                    ("activity", "com.example.app.MainActivity"),
                ])

    def test_rejects_doctype_entity_in_xml(self) -> None:
        evil = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><manifest/>'
        with self.assertRaises(AarDiffError) as ctx:
            parse_manifest_bytes(evil)
        self.assertEqual(ctx.exception.code, "E_INVALID_MANIFEST")
