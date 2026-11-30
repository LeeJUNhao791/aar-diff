# aar-diff Design Contract

Status: Baseline design contract for `v0.1.0-preview.1`.

## 1. Purpose and Scope

`aar-diff` performs a deterministic, offline, zero-dependency static comparison between two Android library or application archives (`old_archive -> new_archive`, supporting `.aar`, `.apk`, and `.jar`) across four compatibility dimensions:

1. **`jvm_api`**: Public classes and `public`/`protected` methods & fields inside `classes.jar`, `libs/*.jar`, or `.class` entries.
2. **`native_jni`**: Native ABIs, `.so` files under `jni/<abi>/*.so` or `lib/<abi>/*.so`, ABI/ELF header alignment, and exported `STT_FUNC` (`GLOBAL`/`WEAK`) JNI symbols (`JNI_OnLoad`, `Java_*`).
3. **`page_size_16kb`**: ELF64 `PT_LOAD` `p_align >= 16384` (power of 2) and congruence `(p_offset - p_vaddr) % p_align == 0`.
4. **`manifest`**: `AndroidManifest.xml` (text XML in AARs and compiled binary AXML in APKs) checking `<uses-permission>` additions, `android:exported="true"` component additions, and `minSdkVersion`/`targetSdkVersion` shifts.

### Explicit Non-Goals and Honesty Limits

- Static binary diffing **does not prove runtime behavior**, functional correctness, dynamic `RegisterNatives` JNI registration, ProGuard/R8 consumer keep-rule survival, or real-device execution.
- DEX-only APKs (`classes*.dex` without `classes.jar`) report `jvm_api.status = "not_applicable"` with an explicit note rather than guessing Java APIs from unparsed DEX bytecode.
- Test fixtures generated in `tests/fixtures.py` are explicitly synthetic test constructions, not outputs of an Android Gradle/NDK build.

## 2. Resource Bounds and Input Limits

All binary reads use bounded slices (`read_bounded_bytes`) before decompression or parsing to prevent zip bombs and unbounded allocations:

| Constant | Limit | Description |
| --- | --- | --- |
| `MAX_ARCHIVE_BYTES` | 256 MiB (`268,435,456` bytes) | Maximum input `.aar`/`.apk`/`.jar` file size |
| `MAX_ENTRY_BYTES` | 128 MiB (`134,217,728` bytes) | Maximum uncompressed size of `classes.jar`, `libs/*.jar`, or a `.so` binary |
| `MAX_ARCHIVE_ENTRIES` | 50,000 | Maximum entries per ZIP/JAR container |
| `MAX_CLASS_BYTES` | 16 MiB (`16,777,216` bytes) | Maximum `.class` file size |
| `MAX_MANIFEST_BYTES` | 8 MiB (`8,388,608` bytes) | Maximum `AndroidManifest.xml` size |

Unsafe ZIP entries (backslashes `\`, leading `/`, `..` path traversal, or duplicate entry paths) are rejected with `E_INVALID_ARCHIVE`. XML manifests containing `<!DOCTYPE` or `<!ENTITY` declarations are rejected with `E_INVALID_MANIFEST`.

## 3. Compatibility Rules by Dimension

### `jvm_api`

- **Breaking (`exit 1`)**:
  - Public class removed or visibility narrowed (`REMOVED_PUBLIC_CLASS`)
  - Class kind changed (`class <-> interface`), made `final`, made `abstract`, superclass changed, or implemented interface removed (`CLASS_KIND_CHANGED`, `CLASS_MADE_FINAL`, `CLASS_MADE_ABSTRACT`, `SUPERCLASS_CHANGED`, `REMOVED_INTERFACE`)
  - Exported `public`/`protected` method removed (`REMOVED_PUBLIC_METHOD`), method signature changed for surviving method name (`METHOD_SIGNATURE_CHANGED`), visibility narrowed `public -> protected` (`METHOD_VISIBILITY_NARROWED`), `static` flipped (`METHOD_STATIC_CHANGED`), overridable method made `final` (`METHOD_MADE_FINAL`), concrete method made `abstract` (`METHOD_MADE_ABSTRACT`)
  - Non-default abstract method added to a `public interface` (`INTERFACE_ABSTRACT_METHOD_ADDED`)
  - Exported `public`/`protected` field removed (`REMOVED_PUBLIC_FIELD`), field descriptor/type changed (`FIELD_TYPE_CHANGED`), visibility narrowed (`FIELD_VISIBILITY_NARROWED`), `static` flipped (`FIELD_STATIC_CHANGED`), mutable field made `final` (`FIELD_MADE_FINAL`)
- **Compatible (`exit 0`)**:
  - New public classes, concrete/default methods, method overloads preserving existing descriptors, and new fields.

### `native_jni`

- **Breaking (`exit 1`)**:
  - Native ABI removed (`REMOVED_ABI`)
  - Native `.so` library removed for a surviving ABI (`REMOVED_NATIVE_LIBRARY`)
  - Exported `JNI_OnLoad` or `Java_*` symbol removed (`REMOVED_JNI_SYMBOL`)
  - ELF class/machine header contradicts directory ABI (`ABI_MISMATCH`)
- **Warnings (non-breaking)**:
  - Non-JNI exported `STT_FUNC` symbol removed (`REMOVED_EXPORTED_SYMBOL`) — surfaced transparently without false-failing toolchain internals.

### `page_size_16kb`

- Applies to 64-bit (`ELF64`) `.so` binaries (`arm64-v8a`, `x86_64`, `riscv64`).
- **Breaking (`exit 1`)**:
  - Existing 64-bit `.so` regressed from 16 KB aligned (`>= 16384`, power of 2, `(p_offset - p_vaddr) % p_align == 0`) to unaligned (`PAGE_SIZE_16KB_REGRESSION`, e.g., `16384 -> 4096`)
  - Newly introduced 64-bit `.so` is not 16 KB aligned (`NEW_UNALIGNED_64BIT_SO`)
- **Warnings (non-breaking)**:
  - Pre-existing unaligned 64-bit `.so` (`4096 -> 4096`) is flagged via `PREEXISTING_UNALIGNED_64BIT_SO` so unrelated additive updates are not misclassified as diff regressions.

### `manifest`

- **Breaking (`exit 1`)**:
  - Added `<uses-permission>` / `<uses-permission-sdk-23>` (`ADDED_PERMISSION`), unless `--allow-permission-additions` is specified
  - Added `android:exported="true"` component (`ADDED_EXPORTED_COMPONENT`)
  - `minSdkVersion` increased (`MIN_SDK_INCREASED`)
- **Warnings (non-breaking)**:
  - Added permission when `--allow-permission-additions` is set (`ADDED_PERMISSION_ALLOWED`)
  - `targetSdkVersion` shifted (`TARGET_SDK_SHIFTED`) or `minSdkVersion` newly specified where previously absent (`MIN_SDK_ADDED`).

## 4. Exit Codes & Error Codes

| Exit Code | Meaning | Output Stream |
| --- | --- | --- |
| `0` | Compatible (no breaking changes or regressions) | Deterministic JSON on stdout (`report.json` + `report.md` if `--out` given) |
| `1` | Breaking change or regression detected | Deterministic JSON on stdout (`report.json` + `report.md` if `--out` given) |
| `2` | Invalid arguments, input error, or `--out` already exists | Structured error JSON on `stderr`, empty `stdout` |

Stable error codes emitted under `error.code`:
- `E_ARGUMENT` — invalid CLI arguments
- `E_IO` — missing file, non-regular path, unreadable file, or write failure
- `E_LIMIT` — input exceeds size or entry count ceilings
- `E_INVALID_ARCHIVE` — invalid ZIP/AAR/APK/JAR structure, duplicate entries, unsafe paths, or missing `AndroidManifest.xml`
- `E_INVALID_CLASSFILE` — invalid `.class` magic, constant pool, or truncated structure
- `E_INVALID_ELF` — invalid ELF header, missing `PT_LOAD`, or out-of-bounds section headers
- `E_INVALID_MANIFEST` — invalid XML/AXML syntax or forbidden `DOCTYPE`/`ENTITY`
- `E_OUTPUT_EXISTS` — target `--out` directory or symlink already exists (refuses overwrite)

## 5. Non-Overwrite Output Guarantee

`--out <dir>` is checked before creating any files and created exclusively (`mkdir(..., exist_ok=False)` + `open("x")`) only after both archives parse and diff cleanly. Existing directories (even empty ones) and symlinks are never modified or overwritten.
