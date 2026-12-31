# aar-diff

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar-diff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar-diff/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar-diff)](https://github.com/LeeJUNhao791/aar-diff/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Zero-dependency **Python 3.11+ standard-library** compatibility auditor for Android `.aar`, `.apk`, and `.jar` releases across **JVM public APIs**, **native ABI & JNI symbols**, **16 KB ELF64 page alignment**, and **`AndroidManifest.xml`**.

> Stable release [**v0.1.0**](https://github.com/LeeJUNhao791/aar-diff/releases/tag/v0.1.0): GitHub tag `v0.1.0` matches `pyproject.toml` `0.1.0`; `aar-diff --version` prints `aar-diff 0.1.0` (`pip install aar-diff` once published to PyPI). See [CHANGELOG.md](CHANGELOG.md).

![aar-diff 4-dimensional binary compatibility summary card (synthetic illustration)](docs/assets/aar-diff-demo.svg)

*Illustrative synthetic example showing all four diff dimensions and deterministic exit code `1` on breaking changes.*

![15-second offline CLI replay of aar-diff running a breaking 4-dimensional diff (exit 1), compatible additive upgrade (exit 0), and create-only guard (exit 2) on synthetic archives](docs/assets/aar-diff-demo.gif)

*Edited 15-second terminal replay rendered from real offline `python -B -m aar_diff` runs on synthetic fixtures built with [tests/fixtures.py](tests/fixtures.py) (not a real Gradle/NDK release or device recording). See the [sanitized transcript](docs/assets/aar-diff-demo-transcript.txt) and [renderer script](docs/assets/render_demo.py).*

## Why `aar-diff`

Vendor Android SDK drops and internal AAR upgrades often pass compilation while breaking downstream apps at runtime or failing Google Play compliance:

- A `public` / `protected` Java method or field is silently removed or changes signature inside `classes.jar`.
- A `Java_*` JNI entrypoint or `JNI_OnLoad` disappears from `jni/arm64-v8a/*.so` (`UnsatisfiedLinkError` on device).
- A 64-bit `.so` regresses from 16 KB `PT_LOAD` alignment (`16384` → `4096`), failing Android 15+ 16 KB devices.
- `AndroidManifest.xml` silently adds `<uses-permission>`, sets `android:exported="true"`, or bumps `minSdkVersion`.

`aar-diff` parses `.class` (`0xCAFEBABE`), ELF64/ELF32 (`PT_LOAD` + `.dynsym`/`.dynstr`), and text XML / binary AXML manifests directly in pure Python standard library — **no `javap`, `readelf`, `aapt2`, or third-party `pip` packages required**.

## Quick Start

Requires Python 3.11+ on your `PATH`. Clone the repository and run directly from the repo root (or `pip install --no-deps -e .`; `pip install aar-diff` once published):

```sh
# Stream deterministic JSON report to stdout
python -m aar_diff old.aar new.aar

# Write report.json + PR-ready report.md into a brand-new directory
python -m aar_diff old.aar new.aar --out diff-report

# Allow newly declared <uses-permission> entries (recorded as warnings)
python -m aar_diff old.aar new.aar --allow-permission-additions --out diff-report
```

`--out <dir>` refuses to overwrite any existing file or directory (including empty directories) and writes no output if either input archive fails validation.

## Four Audit Dimensions

| Dimension | What It Inspects | Breaking Checks (`exit 1`) |
| --- | --- | --- |
| `jvm_api` | `classes.jar` / `libs/*.jar` / `.class` (`0xCAFEBABE`); graceful note when only `classes*.dex` exists | Removed public class, class modifier/superclass/interface breakage, removed `public`/`protected` method or field, method signature change, field type change, interface abstract method addition |
| `native_jni` | `jni/<abi>/*.so` or `lib/<abi>/*.so` ELF `.dynsym`/`.dynstr` (`STT_FUNC`, `GLOBAL`/`WEAK`) | Removed ABI, removed `.so` library, removed `JNI_OnLoad` or `Java_*` symbol, ELF ABI header mismatch |
| `page_size_16kb` | 64-bit ELF64 `PT_LOAD` segments (`p_align >= 16384`, power of 2, `(p_offset - p_vaddr) % p_align == 0`) | 16 KB alignment regression (`16384 -> 4096`) or newly introduced `< 16384` 64-bit `.so` (pre-existing `4096 -> 4096` emits a non-breaking warning) |
| `manifest` | Text `AndroidManifest.xml` (AAR) and compiled binary AXML (APK) | Added `<uses-permission>` (unless `--allow-permission-additions`), added `android:exported="true"` component, `minSdkVersion` increase |

## Exit Codes & Error Codes

| Exit Code | `status` | Output Stream | Meaning |
| --- | --- | --- | --- |
| `0` | `compatible` | `stdout` (and `--out/report.{json,md}`) | No breaking changes or regressions detected |
| `1` | `breaking` | `stdout` (and `--out/report.{json,md}`) | At least one breaking change or regression detected |
| `2` | `invalid` | `stderr` JSON (empty `stdout`) | Invalid arguments, unreadable/corrupt archive, size limit exceeded, or existing `--out` directory |

See [docs/design/contract.md](docs/design/contract.md) for the full input-limit specification (`MAX_ARCHIVE_BYTES`, `MAX_ENTRY_BYTES`, etc.), stable `error.code` values (`E_ARGUMENT`, `E_IO`, `E_LIMIT`, `E_INVALID_ARCHIVE`, `E_INVALID_CLASSFILE`, `E_INVALID_ELF`, `E_INVALID_MANIFEST`, `E_OUTPUT_EXISTS`), and compatibility rules.

## GitHub Actions PR Gate

```yaml
- name: Audit AAR compatibility
  run: python -m aar_diff baseline.aar candidate.aar --out diff-report
```

Exit code `1` fails the CI step. This snippet writes reports to the runner only; add a separate artifact-upload step with `if: always()` to retain `diff-report/report.md` and `diff-report/report.json` for PR review.

## Optional Read-Only MCP Adapter

For local AI agent workflows (see [SKILL.md](SKILL.md)), `server.py` wraps the CLI as a decoupled, read-only MCP stdio tool (`aar_diff_compare`, `read_only_hint=True`, `open_world_hint=False`):

```sh
pip install -r requirements-mcp.txt
python server.py
```

The core CLI and `python -m unittest discover -s tests -v` never require `mcp` to be installed.

## Verification & Synthetic Fixtures

```sh
python -B -m unittest discover -s tests -v
```

All test fixtures in [tests/fixtures.py](tests/fixtures.py) are **synthetic** `.class`, ELF64/ELF32 `.so`, text XML, and binary AXML archives built deterministically in pure Python.

## Scope & Explicit Limits

- **Static binary diff only**: A `compatible` (`exit 0`) verdict inspects binary surface contracts only — it does **not** prove runtime behavior, dynamic JNI `RegisterNatives` bindings, ProGuard/R8 keep-rule survival, or real-device execution.
- **DEX-only APKs**: When an archive contains `classes*.dex` without `classes.jar` or `.class` entries, `jvm_api` reports `not_applicable` with an explicit note while `native_jni`, `page_size_16kb`, and `manifest` (via binary AXML) still run.

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md). Released under the [MIT License](LICENSE) (`Copyright (c) 2026 LeeJUNhao791`).
