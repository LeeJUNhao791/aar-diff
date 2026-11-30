"""Tests for the optional read-only MCP adapter contract without requiring mcp installed."""

from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import server
from aar_diff.classfile import ACC_PUBLIC
from tests.fixtures import build_archive, build_class_bytes, build_elf_so, build_jar_bytes, build_manifest_xml


class McpAdapterContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aar_diff_mcp_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_tool_contract_schema_and_read_only_annotations(self) -> None:
        contract = server.get_tool_contract()
        self.assertEqual(contract["name"], "aar_diff_compare")
        self.assertEqual(contract["annotations"], {"read_only_hint": True, "open_world_hint": False})
        schema = contract["input_schema"]
        self.assertEqual(set(schema["required"]), {"old_archive", "new_archive"})
        self.assertEqual(
            set(schema["properties"]),
            {"old_archive", "new_archive", "allow_permission_additions"},
        )
        self.assertEqual(schema["properties"]["allow_permission_additions"]["type"], "boolean")
        self.assertFalse(schema["additionalProperties"])

    def test_wrapper_handles_compatible_breaking_invalid_and_switch_like_paths(self) -> None:
        old_aar = self.tmp / "--baseline.aar"
        new_aar = self.tmp / "candidate.aar"
        cls_old = build_class_bytes("com/example/Sdk", methods=(("init", "()V", ACC_PUBLIC),))
        cls_new = build_class_bytes("com/example/Sdk", methods=())
        so = build_elf_so(is_64=True, machine=183, p_align=16384, symbols=(("JNI_OnLoad", 1, 2, 0, 1),))
        manifest = build_manifest_xml(permissions=("android.permission.INTERNET",))
        build_archive(
            old_aar,
            {
                "AndroidManifest.xml": manifest,
                "classes.jar": build_jar_bytes({"com/example/Sdk.class": cls_old}),
                "jni/arm64-v8a/libdevice.so": so,
            },
        )
        build_archive(
            new_aar,
            {
                "AndroidManifest.xml": manifest,
                "classes.jar": build_jar_bytes({"com/example/Sdk.class": cls_new}),
                "jni/arm64-v8a/libdevice.so": so,
            },
        )
        before_hashes = {
            old_aar: hashlib.sha256(old_aar.read_bytes()).hexdigest(),
            new_aar: hashlib.sha256(new_aar.read_bytes()).hexdigest(),
        }

        orig_run = subprocess.run
        with patch.object(
            server.subprocess,
            "run",
            side_effect=lambda *args, **kwargs: orig_run(*args, cwd=self.tmp, **kwargs),
        ):
            res_ok = server.aar_diff_compare("--baseline.aar", "--baseline.aar")
            self.assertEqual(res_ok.exit_code, 0)
            self.assertEqual(res_ok.report["status"], "compatible")

            res_break = server.aar_diff_compare("--baseline.aar", "candidate.aar")
            self.assertEqual(res_break.exit_code, 1)
            self.assertEqual(res_break.report["status"], "breaking")

            res_invalid = server.aar_diff_compare("--baseline.aar", "missing.aar")
            self.assertEqual(res_invalid.exit_code, 2)
            self.assertEqual(res_invalid.report["status"], "invalid")

        # Read-only guarantee: no new files created and input hashes identical
        self.assertEqual({p.name for p in self.tmp.iterdir()}, {"--baseline.aar", "candidate.aar"})
        self.assertEqual(
            before_hashes,
            {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before_hashes},
        )

    def test_wrapper_surfaces_launch_and_protocol_errors_cleanly(self) -> None:
        with patch.object(server.subprocess, "run", side_effect=OSError("launch denied")):
            with self.assertRaisesRegex(Exception, "Could not start aar-diff CLI"):
                server.aar_diff_compare("a.aar", "b.aar")

        bad_proc = subprocess.CompletedProcess(
            args=["aar_diff"], returncode=0, stdout=b"not-json", stderr=b""
        )
        with patch.object(server.subprocess, "run", return_value=bad_proc):
            with self.assertRaisesRegex(Exception, "did not return valid JSON"):
                server.aar_diff_compare("a.aar", "b.aar")

        mismatch_proc = subprocess.CompletedProcess(
            args=["aar_diff"], returncode=0, stdout=b'{"status":"breaking","exit_code":1}', stderr=b""
        )
        with patch.object(server.subprocess, "run", return_value=mismatch_proc):
            with self.assertRaisesRegex(Exception, "Unexpected aar-diff CLI response"):
                server.aar_diff_compare("a.aar", "b.aar")
