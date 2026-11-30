---
name: aar-diff
description: Compare two versions of an Android AAR, APK, or JAR offline across JVM public/protected APIs, native ABI/JNI symbols, 16 KB ELF64 page alignment, and AndroidManifest permissions/exported components/SDK shifts. Use when reviewing Android SDK upgrades, native JNI regressions, or 16 KB page-size compatibility before releasing or consuming an artifact.
license: MIT
---

# AAR Diff Compatibility Check

Compare a baseline archive and a candidate archive with zero third-party Python dependencies (Python 3.11+ stdlib only):

```sh
python -m aar_diff old.aar new.aar --out diff-report
```

Omit `--out <dir>` to stream the deterministic JSON report directly to stdout without writing files.

## Options

- `--out <new_dir>`: Write `report.json` and PR-ready `report.md` into a brand-new directory. Fails with exit code `2` (`E_OUTPUT_EXISTS`) if `<new_dir>` already exists.
- `--allow-permission-additions`: Downgrade newly added `<uses-permission>` entries from breaking (`exit 1`) to warnings.

## Exit Codes and Triage

- `0` (`compatible`): No breaking JVM, native/JNI, 16 KB alignment, or manifest regressions detected.
- `1` (`breaking`): At least one breaking change or regression detected; inspect `breaking_changes` in JSON or `report.md`.
- `2` (`invalid`): Invalid arguments, missing/corrupt archive, size limit exceeded, or existing `--out` directory.

## Optional MCP Tool

When `mcp==2.3.0` is installed, `server.py` exposes the read-only stdio tool `aar_diff_compare(old_archive, new_archive, allow_permission_additions=False)` returning `{exit_code, report}`.

## Scope Limits

`aar-diff` performs static binary inspection only. A `compatible` result does not prove runtime behavior, dynamic `RegisterNatives` JNI registration, R8/ProGuard consumer keep-rule survival, or real-device execution.
