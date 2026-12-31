# Changelog

Dates follow UTC release planning dates.

## Unreleased

## [0.1.0] - 2026-12-31

First stable SemVer release promoted from `v0.1.0-preview.1`.

### Added
- Add PEP 621 zero-dependency `pyproject.toml` (`setuptools.build_meta`, version `0.1.0`, console script `aar-diff = "aar_diff.__main__:main"`) and `MANIFEST.in` while preserving the existing `aar_diff/` layout and `python -m aar_diff` invocation.
- Add `.github/workflows/publish-pypi.yml` for PyPI Trusted Publishing (OIDC) on GitHub Release publication and manual `workflow_dispatch` (with optional TestPyPI toggle), including unit tests, `python -m build`, `twine check`, and a fresh-venv wheel CLI smoke test.
- Add CLI `--version` and default `tool_version` consistency test in `tests/test_cli_and_diff.py`.

### Changed
- Promote package and runtime version to stable `0.1.0` across `aar_diff/__init__.py`, `aar_diff/diff.py`, and `docs/design/contract.md`.
- Update `README.md` and `README.zh-CN.md` release badges to `/releases/latest`, add a stable `v0.1.0` release note (noting PyPI installation once published), and keep exact line-for-line parity between EN and CN docs.

### Verification
- Verified offline via `python -B -m unittest discover -s tests -v`, wheel/sdist build checks, and fresh-venv `aar-diff --version` smoke test against synthetic fixtures.

## v0.1.0-preview.1 - 2026-11-30

- Add pure Python 3.11+ standard-library 4-dimensional compatibility audit (`jvm_api`, `native_jni`, `page_size_16kb`, `manifest`) for Android `.aar`, `.apk`, and `.jar` archives.
- Implement pure-Python JVM `.class` bytecode parser (`0xCAFEBABE`, constant pool, public/protected methods and fields, signature changes, interface abstract method additions) and graceful `classes*.dex` note for DEX-only APKs.
- Implement pure-Python ELF64/ELF32 parser reading `PT_LOAD` `p_align` and congruence (16 KB regression detection `16384 -> 4096` and newly introduced unaligned 64-bit `.so`) plus `.dynsym`/`.dynstr` exported symbols (`JNI_OnLoad`, `Java_*`).
- Implement `AndroidManifest.xml` parser supporting both text XML (AAR) and compiled binary AXML (APK) to detect added permissions, added `exported="true"` components, and `minSdkVersion`/`targetSdkVersion` shifts.
- Add deterministic JSON and PR-ready Markdown reporting (`--out <new_dir>` refusing to overwrite existing directories) and `--allow-permission-additions` policy flag.
- Add optional decoupled read-only MCP stdio adapter (`server.py` with `aar_diff_compare`, `requirements-mcp.txt`, `SKILL.md`) and pure-Python synthetic fixture test suite.
