"""Optional local, read-only MCP stdio adapter for the aar-diff CLI.

The core `aar_diff` package uses only the Python 3.11+ standard library and does
not depend on `mcp`. This module imports `mcp` conditionally so its helper logic
and tool contract remain importable and testable without `mcp` installed.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent
TOOL_NAME = "aar_diff_compare"
TOOL_ANNOTATIONS = {
    "read_only_hint": True,
    "open_world_hint": False,
}
TOOL_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "old_archive": {
            "type": "string",
            "description": "Path to baseline .aar, .apk, or .jar archive.",
        },
        "new_archive": {
            "type": "string",
            "description": "Path to candidate .aar, .apk, or .jar archive.",
        },
        "allow_permission_additions": {
            "type": "boolean",
            "default": False,
            "description": "Downgrade newly added <uses-permission> entries from breaking to warnings.",
        },
    },
    "required": ["old_archive", "new_archive"],
    "additionalProperties": False,
}


class AarDiffToolError(RuntimeError):
    """Raised when the underlying aar-diff CLI cannot execute or violates its JSON protocol."""


try:
    from mcp.server import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError as _McpToolError
    from mcp.types import ToolAnnotations

    HAS_MCP = True
except ImportError:  # pragma: no cover - verified when mcp is absent
    MCPServer = None  # type: ignore[assignment]
    _McpToolError = AarDiffToolError  # type: ignore[assignment,misc]
    ToolAnnotations = None  # type: ignore[assignment]
    HAS_MCP = False


@dataclass
class ComparisonResult:
    """Structured MCP result returning CLI exit code (0/1/2) and JSON report."""

    exit_code: int
    report: dict[str, Any]


def get_tool_contract() -> dict[str, Any]:
    """Return the static MCP tool metadata and schema for inspection and testing."""
    return {
        "name": TOOL_NAME,
        "annotations": dict(TOOL_ANNOTATIONS),
        "input_schema": json.loads(json.dumps(TOOL_INPUT_SCHEMA)),
        "mcp_installed": HAS_MCP,
    }


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    root_str = str(REPO_ROOT)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{root_str}{os.pathsep}{existing}" if existing else root_str
    return env


def run_aar_diff_compare(
    old_archive: str,
    new_archive: str,
    allow_permission_additions: bool = False,
) -> ComparisonResult:
    """Invoke the aar-diff CLI in read-only mode (no --out) and validate its JSON response."""
    if not isinstance(old_archive, str) or not isinstance(new_archive, str):
        raise AarDiffToolError("old_archive and new_archive must be string paths.")
    if not isinstance(allow_permission_additions, bool):
        raise AarDiffToolError("allow_permission_additions must be a boolean.")

    cmd = [sys.executable, "-B", "-m", "aar_diff"]
    if allow_permission_additions:
        cmd.append("--allow-permission-additions")
    cmd.extend(["--", old_archive, new_archive])

    try:
        completed = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_cli_env(),
        )
    except (OSError, ValueError) as exc:
        raise AarDiffToolError(f"Could not start aar-diff CLI: {exc}") from exc

    if completed.returncode in (0, 1):
        try:
            report = json.loads(completed.stdout)
        except (ValueError, RecursionError) as exc:
            detail = completed.stderr.decode("utf-8", errors="replace").strip()
            raise AarDiffToolError(
                f"aar-diff CLI did not return valid JSON (exit {completed.returncode}). {detail}"
            ) from exc
        expected_status = "compatible" if completed.returncode == 0 else "breaking"
        if (
            not isinstance(report, dict)
            or report.get("status") != expected_status
            or report.get("exit_code") != completed.returncode
        ):
            raise AarDiffToolError(
                f"Unexpected aar-diff CLI response for exit {completed.returncode}."
            )
        return ComparisonResult(exit_code=completed.returncode, report=report)

    if completed.returncode == 2:
        try:
            report = json.loads(completed.stderr)
        except (ValueError, RecursionError) as exc:
            detail = completed.stderr.decode("utf-8", errors="replace").strip()
            raise AarDiffToolError(
                f"aar-diff CLI exited 2 without valid JSON error: {detail}"
            ) from exc
        if not isinstance(report, dict) or report.get("status") != "invalid":
            raise AarDiffToolError("Unexpected aar-diff CLI error payload for exit 2.")
        return ComparisonResult(exit_code=2, report=report)

    raise AarDiffToolError(f"Unexpected aar-diff CLI exit code: {completed.returncode}.")


def aar_diff_compare(
    old_archive: str,
    new_archive: str,
    allow_permission_additions: bool = False,
) -> ComparisonResult:
    """Compare two local Android AAR/APK/JAR archives across 4 static compatibility dimensions.

    All paths are local; relative paths resolve against the server launch working
    directory. Read-only: never writes output directories or modifies archives.
    Returns CLI exit code (0 compatible, 1 breaking, 2 invalid) and full JSON report.
    """
    try:
        return run_aar_diff_compare(
            old_archive=old_archive,
            new_archive=new_archive,
            allow_permission_additions=allow_permission_additions,
        )
    except AarDiffToolError as exc:
        if HAS_MCP:
            raise _McpToolError(str(exc)) from exc
        raise


mcp = MCPServer("aar-diff") if HAS_MCP and MCPServer is not None else None
if mcp is not None and ToolAnnotations is not None:  # pragma: no cover - requires optional mcp
    mcp.tool(
        annotations=ToolAnnotations(
            read_only_hint=TOOL_ANNOTATIONS["read_only_hint"],
            open_world_hint=TOOL_ANNOTATIONS["open_world_hint"],
        )
    )(aar_diff_compare)


def main() -> int:
    if mcp is None:
        sys.stderr.write(
            "Optional MCP dependency is not installed. Run: pip install -r requirements-mcp.txt\n"
        )
        return 2
    mcp.run(transport="stdio")  # pragma: no cover
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
