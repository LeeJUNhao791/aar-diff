"""Deterministic JSON serialization, PR-ready Markdown rendering, and safe output writing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .errors import AarDiffError


def _md_cell(value: Any) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "'")


def format_report_json(report: dict[str, Any]) -> str:
    """Serialize report deterministically as formatted UTF-8/ASCII JSON."""
    return json.dumps(report, indent=2, ensure_ascii=True) + "\n"


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a deterministic PR-ready Markdown summary from a diff report."""
    status = report["status"]
    exit_code = report["exit_code"]
    old_in = report["inputs"]["old"]
    new_in = report["inputs"]["new"]
    summary = report["summary"]
    dims = report["dimensions"]

    verdict_badge = "BREAKING" if status == "breaking" else "COMPATIBLE"
    lines: list[str] = [
        "# aar-diff Compatibility Report",
        "",
        f"**Result:** `{verdict_badge}` (`status={status}`, `exit_code={exit_code}`)",
        "",
        "## Archives",
        "",
        "| Role | Path | Type | Size (bytes) | SHA-256 |",
        "| --- | --- | --- | ---: | --- |",
        f"| Old | `{_md_cell(old_in['path'])}` | `{old_in['archive_type']}` | {old_in['size_bytes']} | `{old_in['sha256'][:16]}...` |",
        f"| New | `{_md_cell(new_in['path'])}` | `{new_in['archive_type']}` | {new_in['size_bytes']} | `{new_in['sha256'][:16]}...` |",
        "",
        "## 4-Dimension Summary",
        "",
        "| Dimension | Status | Highlights |",
        "| --- | --- | --- |",
    ]

    dim_highlights = {
        "jvm_api": _jvm_highlight(dims["jvm_api"]),
        "native_jni": _jni_highlight(dims["native_jni"]),
        "page_size_16kb": _page_highlight(dims["page_size_16kb"]),
        "manifest": _manifest_highlight(dims["manifest"]),
    }
    for dim_name in ("jvm_api", "native_jni", "page_size_16kb", "manifest"):
        dim_status = summary["dimensions"][dim_name]
        lines.append(f"| `{dim_name}` | `{dim_status}` | {_md_cell(dim_highlights[dim_name])} |")

    lines.extend(["", "## Breaking Changes", ""])
    breaking = report["breaking_changes"]
    if not breaking:
        lines.append("No breaking binary compatibility changes or regressions detected.")
    else:
        lines.extend([
            "| Dimension | Code | Subject | Details |",
            "| --- | --- | --- | --- |",
        ])
        for item in breaking:
            lines.append(
                f"| `{item['dimension']}` | `{item['code']}` | `{_md_cell(item['subject'])}` | {_md_cell(item['message'])} |"
            )

    warnings = report["warnings"]
    if warnings:
        lines.extend(["", "## Warnings & Policy Notes", ""])
        for item in warnings:
            lines.append(f"- **[{item['dimension']}] `{item['code']}`** `{_md_cell(item['subject'])}`: {_md_cell(item['message'])}")

    lines.extend(["", "## Additive Changes", ""])
    additives = _collect_additives(dims)
    if not additives:
        lines.append("No additive public surface changes detected.")
    else:
        for line in additives:
            lines.append(f"- {line}")

    lines.extend(["", "## Scope & Limits", ""])
    for limit in report["scope_limits"]:
        lines.append(f"- {_md_cell(limit)}")
    lines.append("")
    return "\n".join(lines)


def _jvm_highlight(jvm: dict[str, Any]) -> str:
    if jvm["status"] == "not_applicable":
        return jvm.get("note") or "Not applicable"
    return (
        f"classes {jvm['old_public_class_count']}->{jvm['new_public_class_count']}, "
        f"-cls={len(jvm['removed_classes'])}, "
        f"-meth={len(jvm['removed_methods'])}, "
        f"sig_chg={len(jvm['signature_changed_methods'])}, "
        f"-fld={len(jvm['removed_fields']) + len(jvm['changed_fields'])}, "
        f"+cls={len(jvm['added_classes'])}, +meth={len(jvm['added_methods'])}"
    )


def _jni_highlight(jni: dict[str, Any]) -> str:
    if jni["status"] == "not_applicable":
        return jni.get("note") or "Not applicable"
    return (
        f"ABIs {','.join(jni['old_abis']) or 'none'}->{','.join(jni['new_abis']) or 'none'}, "
        f"-abi={len(jni['removed_abis'])}, -lib={len(jni['removed_libraries'])}, "
        f"-jni={len(jni['removed_jni_symbols'])}, +jni={len(jni['added_jni_symbols'])}"
    )


def _page_highlight(page: dict[str, Any]) -> str:
    if page["status"] == "not_applicable":
        return page.get("note") or "Not applicable"
    return (
        f"regressions={len(page['regressions'])}, "
        f"new_unaligned={len(page['new_unaligned_libraries'])}, "
        f"preexisting_unaligned={len(page['preexisting_unaligned'])}, "
        f"improved={len(page['improved_libraries'])}"
    )


def _manifest_highlight(manifest: dict[str, Any]) -> str:
    if manifest["status"] == "not_applicable":
        return manifest.get("note") or "Not applicable"
    sdk = manifest["sdk_versions"]
    return (
        f"minSdk {sdk['old']['min_sdk']}->{sdk['new']['min_sdk']}, "
        f"targetSdk {sdk['old']['target_sdk']}->{sdk['new']['target_sdk']}, "
        f"+perm={len(manifest['added_permissions'])}, "
        f"+exported={len(manifest['added_exported_components'])}"
    )


def _collect_additives(dims: dict[str, Any]) -> list[str]:
    items: list[str] = []
    jvm = dims["jvm_api"]
    for cls in jvm["added_classes"]:
        items.append(f"`jvm_api`: added public class `{_md_cell(cls)}`")
    for m in jvm["added_methods"]:
        items.append(f"`jvm_api`: added `{m['visibility']}` method `{_md_cell(m['class'])}.{_md_cell(m['name'])}{_md_cell(m['descriptor'])}`")
    for f in jvm["added_fields"]:
        items.append(f"`jvm_api`: added `{f['visibility']}` field `{_md_cell(f['class'])}.{_md_cell(f['name'])}:{_md_cell(f['descriptor'])}`")
    jni = dims["native_jni"]
    for abi in jni["added_abis"]:
        items.append(f"`native_jni`: added ABI `{_md_cell(abi)}`")
    for lib in jni["added_libraries"]:
        items.append(f"`native_jni`: added native library `{_md_cell(lib['abi'])}/{_md_cell(lib['library'])}`")
    for sym in jni["added_jni_symbols"]:
        items.append(f"`native_jni`: added JNI symbol `{_md_cell(sym['abi'])}/{_md_cell(sym['library'])}:{_md_cell(sym['symbol'])}`")
    for imp in dims["page_size_16kb"]["improved_libraries"]:
        items.append(
            f"`page_size_16kb`: improved alignment `{_md_cell(imp['abi'])}/{_md_cell(imp['library'])}` "
            f"({imp['old_min_align']} -> {imp['new_min_align']})"
        )
    return items


def ensure_output_dir_available(out_dir: Path) -> None:
    """Verify the target output directory does not already exist."""
    if out_dir.exists() or out_dir.is_symlink():
        raise AarDiffError(
            "E_OUTPUT_EXISTS",
            f"Output directory already exists and will not be overwritten: {out_dir}",
            str(out_dir),
        )


def write_report_directory(out_dir: Path, json_text: str, markdown_text: str) -> tuple[Path, Path]:
    """Create a brand-new output directory and write report.json + report.md exclusively."""
    ensure_output_dir_available(out_dir)
    try:
        out_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise AarDiffError(
            "E_OUTPUT_EXISTS",
            f"Output directory already exists and will not be overwritten: {out_dir}",
            str(out_dir),
        ) from exc
    except OSError as exc:
        raise AarDiffError("E_IO", f"Failed to create output directory {out_dir}: {exc}", str(out_dir)) from exc

    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    try:
        with json_path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json_text)
        with md_path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(markdown_text)
    except OSError as exc:
        raise AarDiffError(
            "E_IO",
            f"Failed writing report files in {out_dir}: {exc}",
            str(out_dir),
        ) from exc
    return json_path, md_path
