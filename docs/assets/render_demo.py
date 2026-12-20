#!/usr/bin/env python3
"""Render a 15-second offline terminal demo GIF and sanitized transcript for aar-diff.

Runs the real `python -B -m aar_diff` CLI against deterministic synthetic archives
built with `tests.fixtures`:
  1. Breaking 4-dimensional AAR diff (JVM API, native ABI/JNI, 16 KB alignment, Manifest)
     -> exit 1, writes report.json and report.md into a new directory.
  2. Compatible additive AAR upgrade -> exit 0.
  3. Create-only guard check reusing the existing --out directory -> exit 2 (E_OUTPUT_EXISTS).

Usage (from repository root, requires Pillow locally for GIF rendering):
    python -B docs/assets/render_demo.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

ASSETS_DIR = Path(__file__).resolve().parent
REPO_ROOT = ASSETS_DIR.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aar_diff import __version__
from aar_diff.classfile import ACC_FINAL, ACC_PUBLIC, ACC_STATIC
from tests.fixtures import (
    build_archive,
    build_class_bytes,
    build_elf_so,
    build_jar_bytes,
    build_manifest_xml,
)

BASELINE_NAME = "vendor-sdk-1.2.0.aar"
COMPAT_NAME = "vendor-sdk-1.2.1.aar"
BREAKING_NAME = "vendor-sdk-1.3.0-rc1.aar"
REPORT_DIR_NAME = "diff-report"


def _build_demo_archives(work_dir: Path) -> None:
    """Create deterministic synthetic AAR fixtures matching docs/assets/aar-diff-demo.svg."""
    # Baseline: vendor-sdk-1.2.0.aar
    sdk_old = build_class_bytes(
        "com/example/Sdk",
        fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
        methods=(
            ("<init>", "()V", ACC_PUBLIC),
            ("init", "()Z", ACC_PUBLIC),
            ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
            ("legacyReset", "()V", ACC_PUBLIC),
        ),
    )
    so_arm64_ok = build_elf_so(
        is_64=True,
        machine=183,  # EM_AARCH64
        p_align=16384,
        symbols=(
            ("JNI_OnLoad", 1, 2, 0, 1),
            ("Java_com_example_Sdk_init", 1, 2, 0, 1),
            ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
        ),
    )
    so_x86_64_ok = build_elf_so(
        is_64=True,
        machine=62,  # EM_X86_64
        p_align=16384,
        symbols=(
            ("JNI_OnLoad", 1, 2, 0, 1),
            ("Java_com_example_Sdk_init", 1, 2, 0, 1),
            ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
        ),
    )
    manifest_old = build_manifest_xml(
        package="com.example.sdk",
        min_sdk=24,
        target_sdk=34,
        permissions=("android.permission.INTERNET",),
        components=(("service", ".WorkerService", "false"),),
    )
    build_archive(
        work_dir / BASELINE_NAME,
        {
            "AndroidManifest.xml": manifest_old,
            "classes.jar": build_jar_bytes({"com/example/Sdk.class": sdk_old}),
            "jni/arm64-v8a/libdevice.so": so_arm64_ok,
            "jni/x86_64/libdevice.so": so_x86_64_ok,
        },
    )

    # Compatible additive candidate: vendor-sdk-1.2.1.aar
    sdk_compat = build_class_bytes(
        "com/example/Sdk",
        fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
        methods=(
            ("<init>", "()V", ACC_PUBLIC),
            ("init", "()Z", ACC_PUBLIC),
            ("scan", "(Ljava/lang/String;)I", ACC_PUBLIC),
            ("scanV2", "(Ljava/lang/String;I)I", ACC_PUBLIC),
            ("legacyReset", "()V", ACC_PUBLIC),
        ),
    )
    helper_compat = build_class_bytes(
        "com/example/Helper",
        methods=(("<init>", "()V", ACC_PUBLIC),),
    )
    so_arm64_compat = build_elf_so(
        is_64=True,
        machine=183,
        p_align=16384,
        symbols=(
            ("JNI_OnLoad", 1, 2, 0, 1),
            ("Java_com_example_Sdk_init", 1, 2, 0, 1),
            ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
            ("Java_com_example_Sdk_scanV2", 1, 2, 0, 1),
        ),
    )
    so_x86_64_compat = build_elf_so(
        is_64=True,
        machine=62,
        p_align=16384,
        symbols=(
            ("JNI_OnLoad", 1, 2, 0, 1),
            ("Java_com_example_Sdk_init", 1, 2, 0, 1),
            ("Java_com_example_Sdk_scan", 1, 2, 0, 1),
            ("Java_com_example_Sdk_scanV2", 1, 2, 0, 1),
        ),
    )
    build_archive(
        work_dir / COMPAT_NAME,
        {
            "AndroidManifest.xml": manifest_old,
            "classes.jar": build_jar_bytes(
                {
                    "com/example/Sdk.class": sdk_compat,
                    "com/example/Helper.class": helper_compat,
                }
            ),
            "jni/arm64-v8a/libdevice.so": so_arm64_compat,
            "jni/x86_64/libdevice.so": so_x86_64_compat,
        },
    )

    # Breaking 4-D candidate: vendor-sdk-1.3.0-rc1.aar
    sdk_breaking = build_class_bytes(
        "com/example/Sdk",
        fields=(("VERSION", "I", ACC_PUBLIC | ACC_STATIC | ACC_FINAL),),
        methods=(
            ("<init>", "()V", ACC_PUBLIC),
            ("init", "()Z", ACC_PUBLIC),
            ("scan", "(Ljava/lang/String;Z)I", ACC_PUBLIC),
        ),
    )
    so_arm64_breaking = build_elf_so(
        is_64=True,
        machine=183,
        p_align=4096,  # 16 KB -> 4 KB regression
        symbols=(
            ("JNI_OnLoad", 1, 2, 0, 1),
            ("Java_com_example_Sdk_init", 1, 2, 0, 1),
        ),
    )
    manifest_breaking = build_manifest_xml(
        package="com.example.sdk",
        min_sdk=24,
        target_sdk=35,
        permissions=(
            "android.permission.INTERNET",
            "android.permission.ACCESS_FINE_LOCATION",
        ),
        components=(("service", ".WorkerService", "false"),),
    )
    build_archive(
        work_dir / BREAKING_NAME,
        {
            "AndroidManifest.xml": manifest_breaking,
            "classes.jar": build_jar_bytes({"com/example/Sdk.class": sdk_breaking}),
            "jni/arm64-v8a/libdevice.so": so_arm64_breaking,
            "jni/x86_64/libdevice.so": so_x86_64_ok,
        },
    )


def _run_cli(work_dir: Path, *args: str) -> tuple[subprocess.CompletedProcess[str], float]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_ROOT)
    )
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "aar_diff", *args],
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return proc, elapsed_ms


def _sanitize_text(text: str, work_dir: Path) -> str:
    """Redact any host-specific paths, temp directories, usernames, or token-like strings."""
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")

    home = Path.home()
    for path_obj, placeholder in ((work_dir, "<TMP_DIR>"), (home, "<USER_HOME>")):
        variants = {
            str(path_obj),
            str(path_obj).replace("\\", "/"),
            str(path_obj).replace("/", "\\"),
        }
        try:
            resolved = path_obj.resolve()
            variants.update(
                {
                    str(resolved),
                    str(resolved).replace("\\", "/"),
                    str(resolved).replace("/", "\\"),
                }
            )
        except OSError:
            pass
        for variant in sorted(variants, key=len, reverse=True):
            cleaned = cleaned.replace(variant, placeholder)
            cleaned = cleaned.replace(variant.replace("\\", "\\\\"), placeholder)

    cleaned = re.sub(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s\"']+", "<USER_HOME>", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"/(?:Users|home)/[^/\s\"']+", "<USER_HOME>", cleaned)
    cleaned = re.sub(r"(?:sk-|ghp_|github_pat_|AKIA|AIza|xoxb-)[A-Za-z0-9_\-]+", "<REDACTED_SECRET>", cleaned)

    forbidden = re.compile(r"cadabra|[A-Za-z]:[\\/]+Users[\\/]+|/(?:Users|home)/|AppData[\\/]+Local[\\/]+Temp", re.IGNORECASE)
    match = forbidden.search(cleaned)
    if match:
        raise RuntimeError(f"Sanitization check failed; found forbidden pattern: {match.group(0)!r}")
    return cleaned


def _shorten_path_subject(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _load_font(paths: list[str], size: int) -> Any:
    from PIL import ImageFont

    for fp in paths:
        if Path(fp).exists():
            return ImageFont.truetype(fp, size)
    return ImageFont.load_default()


def _write_demo_gif(
    gif_path: Path,
    breaking_rep: dict[str, Any],
    compat_rep: dict[str, Any],
    guard_err: dict[str, Any],
    breaking_ms: float,
    compat_ms: float,
    breaking_exit: int,
    compat_exit: int,
    guard_exit: int,
) -> None:
    """Render a crisp 15-second terminal demo GIF (1040x500, 12 frames = 15,000 ms) via Pillow."""
    from PIL import Image, ImageDraw

    width, height = 1040, 500
    font_candidates = [
        "C:/Windows/Fonts/consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]
    bold_candidates = [
        "C:/Windows/Fonts/consolab.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "DejaVuSansMono-Bold.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]

    font = _load_font(font_candidates, 14)
    font_bold = _load_font(bold_candidates, 14)
    font_title = _load_font(bold_candidates, 14)
    font_small = _load_font(font_candidates, 13)

    c_bg = "#0b1020"
    c_chrome = "#111933"
    c_border = "#253252"
    c_text = "#e2e8f0"
    c_muted = "#94a3b8"
    c_cyan = "#38bdf8"
    c_green = "#34d399"
    c_red = "#f87171"
    c_amber = "#fbbf24"

    b_sum = breaking_rep["summary"]
    c_sum = compat_rep["summary"]
    b_dims = b_sum["dimensions"]
    c_dims = c_sum["dimensions"]

    by_dim: dict[str, list[dict[str, Any]]] = {}
    for item in breaking_rep["breaking_changes"]:
        by_dim.setdefault(item["dimension"], []).append(item)

    jvm_lines: list[tuple[str, bool, str]] = []
    for item in by_dim.get("jvm_api", []):
        jvm_lines.append((c_red, False, f"  - [jvm_api] {item['code']}: {_shorten_path_subject(item['subject'], 68)}"))

    jni_lines: list[tuple[str, bool, str]] = []
    for item in by_dim.get("native_jni", []):
        jni_lines.append((c_red, False, f"  - [native_jni] {item['code']}: {_shorten_path_subject(item['subject'], 66)}"))

    page_lines: list[tuple[str, bool, str]] = []
    for item in by_dim.get("page_size_16kb", []):
        d = item["details"]
        page_lines.append(
            (c_red, True, f"  - [page_size_16kb] {item['code']}: {item['subject']} ({d['old_min_align']} -> {d['new_min_align']})")
        )

    manifest_lines: list[tuple[str, bool, str]] = []
    for item in by_dim.get("manifest", []):
        manifest_lines.append((c_red, False, f"  - [manifest] {item['code']}: {_shorten_path_subject(item['subject'], 68)}"))

    warn_lines: list[tuple[str, bool, str]] = []
    for item in breaking_rep["warnings"]:
        d = item.get("details", {})
        suffix = f" ({d['old']} -> {d['new']})" if "old" in d and "new" in d else ""
        warn_lines.append((c_amber, False, f"  ! [{item['dimension']}] {item['code']}: {item['subject']}{suffix}"))

    scene1_cmd: list[tuple[str, bool, str]] = [
        (c_cyan, True, f"$ python -m aar_diff {BASELINE_NAME} {BREAKING_NAME} --out {REPORT_DIR_NAME}"),
    ]
    scene1_verdict: list[tuple[str, bool, str]] = [
        (
            c_red,
            True,
            f"[BREAKING] exit={breaking_exit} | breaking={b_sum['breaking_count']} | warnings={b_sum['warning_count']} | {breaking_ms:.0f} ms offline",
        ),
        (
            c_muted,
            False,
            f"  dims: jvm_api={b_dims['jvm_api']}, native_jni={b_dims['native_jni']}, page_size_16kb={b_dims['page_size_16kb']}, manifest={b_dims['manifest']}",
        ),
    ]
    scene1_reports: list[tuple[str, bool, str]] = [
        (c_cyan, False, f"  [REPORT] Wrote {REPORT_DIR_NAME}/report.json and {REPORT_DIR_NAME}/report.md (create-only)"),
        (c_red, True, f"$ echo $?  -> {breaking_exit}  (4-D breaking diff caught offline — zero javap/readelf/aapt2)"),
    ]

    s1_step1 = scene1_cmd
    s1_step2 = scene1_cmd + scene1_verdict + jvm_lines
    s1_step3 = s1_step2 + jni_lines
    s1_step4 = s1_step3 + page_lines
    s1_step5 = s1_step4 + manifest_lines + warn_lines
    s1_step6 = s1_step5 + scene1_reports

    sdk_c = compat_rep["dimensions"]["manifest"]["sdk_versions"]["new"]
    jvm_c = compat_rep["dimensions"]["jvm_api"]
    jni_c = compat_rep["dimensions"]["native_jni"]
    scene2_all: list[tuple[str, bool, str]] = [
        (c_cyan, True, f"$ python -m aar_diff {BASELINE_NAME} {COMPAT_NAME}"),
        (
            c_green,
            True,
            f"[COMPATIBLE] exit={compat_exit} | breaking={c_sum['breaking_count']} | additive={c_sum['additive_count']} | warnings={c_sum['warning_count']} | {compat_ms:.0f} ms offline",
        ),
        (
            c_text,
            False,
            f"  - jvm_api={c_dims['jvm_api']}: +cls={len(jvm_c['added_classes'])}, +meth={len(jvm_c['added_methods'])} (0 removed, 0 signature changes)",
        ),
        (
            c_text,
            False,
            f"  - native_jni={c_dims['native_jni']}: ABIs {','.join(jni_c['new_abis'])} preserved, +jni={len(jni_c['added_jni_symbols'])}",
        ),
        (
            c_text,
            False,
            f"  - page_size_16kb={c_dims['page_size_16kb']}: 0 regressions | manifest={c_dims['manifest']}: minSdk={sdk_c['min_sdk']}, targetSdk={sdk_c['target_sdk']}",
        ),
        (c_green, True, f"$ echo $?  -> {compat_exit}"),
        (c_muted, False, ""),
        (c_cyan, True, f"$ python -m aar_diff {BASELINE_NAME} {COMPAT_NAME} --out {REPORT_DIR_NAME}"),
        (
            c_amber,
            True,
            f"[stderr] {guard_err['error']['code']}: Output directory already exists (exit {guard_exit})",
        ),
        (c_amber, True, f"$ echo $?  -> {guard_exit}  (stdout empty; existing --out refused)"),
        (c_muted, False, ""),
        (c_cyan, False, "Synthetic offline replay | Python 3.11+ stdlib | 0 deps | Exit 0 / 1 / 2"),
    ]

    # 12 frames totaling exactly 15,000 ms
    frame_specs: list[tuple[str, list[tuple[str, bool, str]], int, float]] = [
        ("1/3 Breaking 4-D Diff (exit 1)", s1_step1, 700, 0.08),
        ("1/3 Breaking 4-D Diff (exit 1)", s1_step2, 1000, 0.18),
        ("1/3 Breaking 4-D Diff (exit 1)", s1_step3, 1100, 0.28),
        ("1/3 Breaking 4-D Diff (exit 1)", s1_step4, 1200, 0.38),
        ("1/3 Breaking 4-D Diff (exit 1)", s1_step5, 1300, 0.46),
        ("1/3 Breaking 4-D Diff (exit 1)", s1_step6, 2700, 0.54),
        ("2/3 Compatible + 3/3 Guard", scene2_all[:2], 900, 0.66),
        ("2/3 Compatible + 3/3 Guard", scene2_all[:5], 1100, 0.76),
        ("2/3 Compatible + 3/3 Guard", scene2_all[:6], 900, 0.82),
        ("2/3 Compatible + 3/3 Guard", scene2_all[:8], 1000, 0.88),
        ("2/3 Compatible + 3/3 Guard", scene2_all[:10], 1100, 0.94),
        ("2/3 Compatible + 3/3 Guard", scene2_all, 2000, 1.00),
    ]

    total_ms = sum(spec[2] for spec in frame_specs)
    assert total_ms == 15000, f"Expected 15000 ms total duration, got {total_ms}"

    frames: list[Image.Image] = []
    durations: list[int] = []
    max_text_right = 0.0

    for stage_label, lines, duration_ms, progress in frame_specs:
        img = Image.new("RGB", (width, height), c_bg)
        draw = ImageDraw.Draw(img)

        draw.rounded_rectangle([(8, 8), (width - 9, height - 9)], radius=14, fill=c_bg, outline=c_border, width=2)
        draw.rounded_rectangle([(10, 10), (width - 11, 48)], radius=12, fill=c_chrome)
        draw.rectangle([(10, 34), (width - 11, 48)], fill=c_chrome)
        draw.line([(10, 48), (width - 11, 48)], fill=c_border, width=1)

        draw.ellipse([(26, 23), (38, 35)], fill="#ef4444")
        draw.ellipse([(46, 23), (58, 35)], fill="#f59e0b")
        draw.ellipse([(66, 23), (78, 35)], fill="#10b981")

        draw.text((96, 21), f"aar-diff v{__version__} — 4-D Android Binary Compatibility Auditor", fill=c_text, font=font_title)
        pill_w = 270
        draw.rounded_rectangle([(width - pill_w - 22, 17), (width - 22, 41)], radius=10, fill="#1e293b", outline="#334155")
        pill_text_w = draw.textlength(stage_label, font=font_small)
        pill_x = width - pill_w - 22 + (pill_w - pill_text_w) / 2
        draw.text((pill_x, 22), stage_label, fill=c_cyan, font=font_small)

        y = 64
        line_h = 28 if len(lines) <= 13 else 26
        for color, is_bold, text in lines:
            fnt = font_bold if is_bold else font
            if text:
                tw = draw.textlength(text, font=fnt)
                max_text_right = max(max_text_right, 28 + tw)
                draw.text((28, y), text, fill=color, font=fnt)
            y += line_h

        assert y <= height - 34, f"Vertical overflow: y={y} exceeds bar margin in stage {stage_label!r}"

        bar_y = height - 28
        draw.rounded_rectangle([(28, bar_y), (width - 28, bar_y + 8)], radius=4, fill="#1e293b")
        fill_w = max(12, int((width - 56) * progress))
        bar_color = c_green if progress >= 0.65 else c_red
        draw.rounded_rectangle([(28, bar_y), (28 + fill_w, bar_y + 8)], radius=4, fill=bar_color)

        frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=64))
        durations.append(duration_ms)

    assert max_text_right <= width - 26, f"Horizontal overflow: max_text_right={max_text_right:.1f} > {width - 26}"

    gif_path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        gif_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="aar_diff_demo_") as tmp:
        work_dir = Path(tmp)
        _build_demo_archives(work_dir)

        # 1. Breaking 4-dimensional diff -> exit 1 + report.json + report.md
        brk_proc, brk_ms = _run_cli(work_dir, BASELINE_NAME, BREAKING_NAME, "--out", REPORT_DIR_NAME)
        assert brk_proc.returncode == 1, f"Expected exit 1, got {brk_proc.returncode}: {brk_proc.stderr}"
        assert brk_proc.stderr == "", f"Unexpected stderr on breaking diff: {brk_proc.stderr}"
        breaking_rep = json.loads(brk_proc.stdout)
        assert breaking_rep["status"] == "breaking"
        for dim in ("jvm_api", "native_jni", "page_size_16kb", "manifest"):
            assert breaking_rep["summary"]["dimensions"][dim] == "breaking", f"Dimension {dim} was not breaking"
        assert (work_dir / REPORT_DIR_NAME / "report.json").is_file()
        assert (work_dir / REPORT_DIR_NAME / "report.md").is_file()

        # 2. Compatible additive upgrade -> exit 0
        cmp_proc, cmp_ms = _run_cli(work_dir, BASELINE_NAME, COMPAT_NAME)
        assert cmp_proc.returncode == 0, f"Expected exit 0, got {cmp_proc.returncode}: {cmp_proc.stderr}"
        assert cmp_proc.stderr == "", f"Unexpected stderr on compatible diff: {cmp_proc.stderr}"
        compat_rep = json.loads(cmp_proc.stdout)
        assert compat_rep["status"] == "compatible"
        assert compat_rep["summary"]["breaking_count"] == 0
        assert compat_rep["summary"]["additive_count"] > 0

        # 3. Create-only guard refusing existing --out -> exit 2
        grd_proc, _grd_ms = _run_cli(work_dir, BASELINE_NAME, COMPAT_NAME, "--out", REPORT_DIR_NAME)
        assert grd_proc.returncode == 2, f"Expected exit 2, got {grd_proc.returncode}"
        assert grd_proc.stdout == "", f"Expected empty stdout on exit 2, got {grd_proc.stdout!r}"
        guard_err = json.loads(grd_proc.stderr)
        assert guard_err["error"]["code"] == "E_OUTPUT_EXISTS"

        transcript_raw = "\n".join(
            [
                f"# aar-diff v{__version__} — Offline CLI Execution Transcript",
                f"# Provenance: Executed locally via `python -B -m aar_diff` (Python {sys.version.split()[0]} stdlib) against synthetic archives built with tests.fixtures.",
                "# Boundary: Synthetic offline replay only (static binary diff; not a real Gradle/NDK release or device run).",
                "# Redactions: Host-specific paths (if any) redacted to <TMP_DIR>/<USER_HOME>; relative archive filenames used in cwd.",
                "",
                "=== 1/3 Breaking 4-dimensional AAR diff (JVM API + JNI + 16 KB + Manifest) ===",
                f"$ python -B -m aar_diff {BASELINE_NAME} {BREAKING_NAME} --out {REPORT_DIR_NAME}",
                brk_proc.stdout.rstrip("\n"),
                f"[exit_code={brk_proc.returncode}]",
                "",
                "=== 2/3 Compatible additive AAR upgrade ===",
                f"$ python -B -m aar_diff {BASELINE_NAME} {COMPAT_NAME}",
                cmp_proc.stdout.rstrip("\n"),
                f"[exit_code={cmp_proc.returncode}]",
                "",
                "=== 3/3 Create-only guard: refuse overwriting existing --out directory ===",
                f"$ python -B -m aar_diff {BASELINE_NAME} {COMPAT_NAME} --out {REPORT_DIR_NAME}",
                "[stderr]",
                grd_proc.stderr.rstrip("\n"),
                f"[exit_code={grd_proc.returncode}]",
                "",
            ]
        )
        transcript_clean = _sanitize_text(transcript_raw, work_dir)

        transcript_path = ASSETS_DIR / "aar-diff-demo-transcript.txt"
        transcript_path.write_text(transcript_clean, encoding="utf-8", newline="\n")

        gif_path = ASSETS_DIR / "aar-diff-demo.gif"
        _write_demo_gif(
            gif_path,
            breaking_rep,
            compat_rep,
            guard_err,
            brk_ms,
            cmp_ms,
            brk_proc.returncode,
            cmp_proc.returncode,
            grd_proc.returncode,
        )

    print(f"Wrote {transcript_path} ({transcript_path.stat().st_size} bytes)")
    print(f"Wrote {gif_path} ({gif_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
