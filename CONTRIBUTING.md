# Contributing to aar-diff

`aar-diff` performs offline static binary compatibility checks across JVM public/protected APIs, native ABI/JNI exports, 16 KB ELF64 alignment, and `AndroidManifest.xml`. Keep all changes and documentation strictly within static binary diffing — never claim runtime behavior, `RegisterNatives` validation, R8 keep-rule verification, or device acceptance from static checks alone.

## Core Constraints

- The `aar_diff/` package and core unit tests must use **only Python 3.11+ standard library modules** (zero third-party runtime dependencies).
- Keep the optional MCP server (`server.py`, `requirements-mcp.txt`) strictly decoupled and read-only (`read_only_hint=True`, `open_world_hint=False`).
- Never overwrite existing `--out` directories or files when writing evidence reports.

## Verify Changes

Run the full synthetic test suite from the repository root:

```sh
python -B -m unittest discover -s tests -v
```

Keep [README.md](README.md) and [README.zh-CN.md](README.zh-CN.md) synchronized when changing flags, exit codes, or output schemas.

## Reporting Bugs

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md). Include your OS, Python version, exact CLI command, exit code, stdout JSON, and stderr JSON, and provide a minimal reproducible synthetic or publishable archive pair.
