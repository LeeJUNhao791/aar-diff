"""Command-line entry point for python -m aar_diff."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .diff import compare_archives
from .errors import EXIT_INVALID, AarDiffError
from .report import (
    ensure_output_dir_available,
    format_report_json,
    render_markdown_report,
    write_report_directory,
)


class _StructuredParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise AarDiffError("E_ARGUMENT", message, "arguments")


def build_parser() -> argparse.ArgumentParser:
    parser = _StructuredParser(
        prog="python -m aar_diff",
        description="Compare two Android AAR/APK/JAR archives across JVM API, JNI symbols, 16 KB alignment, and AndroidManifest.",
    )
    parser.add_argument("old_archive", help="Path to baseline .aar, .apk, or .jar archive.")
    parser.add_argument("new_archive", help="Path to candidate .aar, .apk, or .jar archive.")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="New output directory for report.json and report.md (refuses to overwrite existing directory).",
    )
    parser.add_argument(
        "--allow-permission-additions",
        action="store_true",
        help="Treat newly added <uses-permission> entries as warnings instead of breaking changes.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"aar-diff {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if args.out is not None:
            ensure_output_dir_available(args.out)
        report = compare_archives(
            args.old_archive,
            args.new_archive,
            allow_permission_additions=args.allow_permission_additions,
            tool_version=__version__,
        )
        json_text = format_report_json(report)
        if args.out is not None:
            markdown_text = render_markdown_report(report)
            write_report_directory(args.out, json_text, markdown_text)
        sys.stdout.write(json_text)
        return int(report["exit_code"])
    except AarDiffError as exc:
        sys.stderr.write(json.dumps(exc.to_dict(), indent=2, ensure_ascii=True) + "\n")
        return EXIT_INVALID
    except OSError as exc:
        err = AarDiffError("E_IO", str(exc), "filesystem")
        sys.stderr.write(json.dumps(err.to_dict(), indent=2, ensure_ascii=True) + "\n")
        return EXIT_INVALID


if __name__ == "__main__":
    sys.exit(main())
