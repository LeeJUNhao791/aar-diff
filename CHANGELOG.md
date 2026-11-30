# Changelog

Dates follow UTC release planning dates.

## Unreleased

## v0.1.0-preview.1 - 2026-11-30

- Add pure Python 3.11+ standard-library 4-dimensional compatibility audit (`jvm_api`, `native_jni`, `page_size_16kb`, `manifest`) for Android `.aar`, `.apk`, and `.jar` archives.
- Implement pure-Python JVM `.class` bytecode parser (`0xCAFEBABE`, constant pool, public/protected methods and fields, signature changes, interface abstract method additions) and graceful `classes*.dex` note for DEX-only APKs.
- Implement pure-Python ELF64/ELF32 parser reading `PT_LOAD` `p_align` and congruence (16 KB regression detection `16384 -> 4096` and newly introduced unaligned 64-bit `.so`) plus `.dynsym`/`.dynstr` exported symbols (`JNI_OnLoad`, `Java_*`).
- Implement `AndroidManifest.xml` parser supporting both text XML (AAR) and compiled binary AXML (APK) to detect added permissions, added `exported="true"` components, and `minSdkVersion`/`targetSdkVersion` shifts.
- Add deterministic JSON and PR-ready Markdown reporting (`--out <new_dir>` refusing to overwrite existing directories) and `--allow-permission-additions` policy flag.
- Add optional decoupled read-only MCP stdio adapter (`server.py` with `aar_diff_compare`, `requirements-mcp.txt`, `SKILL.md`) and pure-Python synthetic fixture test suite.
