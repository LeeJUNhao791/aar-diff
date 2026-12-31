# aar-diff

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar-diff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar-diff/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar-diff)](https://github.com/LeeJUNhao791/aar-diff/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

零第三方依赖的 **Python 3.11+ 标准库** Android `.aar` / `.apk` / `.jar` 四维兼容性静态审计工具，覆盖 **JVM 公开 API**、**Native ABI 与 JNI 符号**、**16 KB ELF64 页对齐** 以及 **`AndroidManifest.xml` 变更**。

> 稳定版 [**v0.1.0**](https://github.com/LeeJUNhao791/aar-diff/releases/tag/v0.1.0)：GitHub 标签 `v0.1.0` 与 `pyproject.toml` 中的 `0.1.0` 一致；`aar-diff --version` 输出 `aar-diff 0.1.0`（发布至 PyPI 后可通过 `pip install aar-diff` 安装）。参见 [CHANGELOG.md](CHANGELOG.md)。

![aar-diff 四维二进制兼容性摘要示意图（合成示例）](docs/assets/aar-diff-demo.svg)

*上图为合成示例输出，展示四个审计维度的破坏性变更检测及退出码 `1`。*

![aar-diff 15 秒离线 CLI 演示：合成归档四维破坏性变更（退出码 1）、兼容增量升级（退出码 0）及只新建输出目录守卫（退出码 2）](docs/assets/aar-diff-demo.gif)

*编辑后的 15 秒终端回放，渲染自针对 [tests/fixtures.py](tests/fixtures.py) 合成夹具的真实离线 `python -B -m aar_diff` 运行结果（非真实 Gradle/NDK 产物或真机录制）。详见[脱敏完整输出](docs/assets/aar-diff-demo-transcript.txt)与[渲染脚本](docs/assets/render_demo.py)。*

## 为什么需要 `aar-diff`

第三方 SDK 交付或内部 AAR 升级经常在编译期悄无声息地引入运行时或上架合规风险：

- `classes.jar` 中 `public` / `protected` Java 方法、字段被移除或签名发生变化。
- `jni/arm64-v8a/*.so` 丢失 `Java_*` JNI 符号或 `JNI_OnLoad`，导致真机 `UnsatisfiedLinkError`。
- 64 位 `.so` 的 `PT_LOAD` 对齐从 `16384` 退化为 `4096`，无法兼容 Android 15+ 16 KB 页大小设备。
- `AndroidManifest.xml` 静默新增 `<uses-permission>`、暴露 `android:exported="true"` 组件或抬高 `minSdkVersion`。

`aar-diff` 纯基于 Python 标准库解析 `.class`（`0xCAFEBABE`）、ELF64/ELF32（`PT_LOAD` 与 `.dynsym`/`.dynstr`）以及文本 XML / 二进制 AXML 清单，**无需安装 `javap`、`readelf`、`aapt2` 或任何第三方 `pip` 包**。

## 快速开始

确保 `PATH` 中已安装 Python 3.11+，在仓库根目录直接运行（或执行 `pip install --no-deps -e .`；发布至 PyPI 后可执行 `pip install aar-diff`）：

```sh
# 将确定性 JSON 报告输出到标准输出
python -m aar_diff old.aar new.aar

# 将 report.json 与 PR 友好的 report.md 写入全新目录（拒绝覆盖已存在目录）
python -m aar_diff old.aar new.aar --out diff-report

# 允许新增 <uses-permission>（降级为 warning，不触发退出码 1）
python -m aar_diff old.aar new.aar --allow-permission-additions --out diff-report
```

`--out <dir>` 严格拒绝覆盖任何已存在的目录或文件（包括空目录），且输入归档校验失败时不会创建输出目录。

## 四个审计维度

| 维度 | 检查对象 | 破坏性判定（退出码 `1`） |
| --- | --- | --- |
| `jvm_api` | `classes.jar` / `libs/*.jar` / `.class`（`0xCAFEBABE`）；若仅含 `classes*.dex` 则优雅记录说明 | 移除 `public` 类、类修饰符/父类/接口破坏、移除 `public`/`protected` 方法或字段、方法签名变更、字段类型变更、公开接口新增抽象方法 |
| `native_jni` | `jni/<abi>/*.so` 或 `lib/<abi>/*.so` 的 ELF `.dynsym`/`.dynstr`（`STT_FUNC`、`GLOBAL`/`WEAK`） | 移除 ABI、移除 `.so` 动态库、移除 `JNI_OnLoad` 或 `Java_*` 导出符号、ELF 头与路径 ABI 不匹配 |
| `page_size_16kb` | 64 位 ELF64 `PT_LOAD` 段（`p_align >= 16384`、2 的幂次且 `(p_offset - p_vaddr) % p_align == 0`） | 16 KB 对齐退化（`16384 -> 4096`）或新增 `< 16384` 的 64 位 `.so`（基线已为 `4096 -> 4096` 仅输出 warning） |
| `manifest` | AAR 文本 `AndroidManifest.xml` 与 APK 编译后二进制 AXML | 新增 `<uses-permission>`（未开启 `--allow-permission-additions` 时）、新增 `android:exported="true"` 组件、`minSdkVersion` 抬升 |

## 退出码与错误码

| 退出码 | `status` | 输出流 | 含义 |
| --- | --- | --- | --- |
| `0` | `compatible` | `stdout`（若指定 `--out` 则同步写入 `report.{json,md}`） | 未检测到破坏性变更或回归 |
| `1` | `breaking` | `stdout`（若指定 `--out` 则同步写入 `report.{json,md}`） | 检测到至少一项破坏性变更或 16 KB 对齐退化 |
| `2` | `invalid` | `stderr` 输出结构化 JSON（`stdout` 为空） | 参数错误、归档损坏/缺失、超出大小上限或 `--out` 目录已存在 |

完整输入上限（`MAX_ARCHIVE_BYTES`、`MAX_ENTRY_BYTES` 等）、稳定错误码（`E_ARGUMENT`、`E_IO`、`E_LIMIT`、`E_INVALID_ARCHIVE`、`E_INVALID_CLASSFILE`、`E_INVALID_ELF`、`E_INVALID_MANIFEST`、`E_OUTPUT_EXISTS`）及兼容判定细则请参阅 [docs/design/contract.md](docs/design/contract.md)。

## GitHub Actions PR 门禁示例

```yaml
- name: Audit AAR compatibility
  run: python -m aar_diff baseline.aar candidate.aar --out diff-report
```

退出码 `1` 会使该 CI 步骤失败。此示例只在 runner 上写入报告；若要保留 PR 审核证据，需要另加带 `if: always()` 的产物上传步骤，上传 `diff-report/report.md` 和 `diff-report/report.json`。

## 可选只读 MCP 适配器

如需在本地 AI Agent 工作流中调用（参见 [SKILL.md](SKILL.md)），`server.py` 提供了完全解耦的只读 MCP stdio 工具 `aar_diff_compare`（`read_only_hint=True`、`open_world_hint=False`）：

```sh
pip install -r requirements-mcp.txt
python server.py
```

核心 CLI 与 `python -m unittest discover -s tests -v` 不依赖 `mcp` 即可完整运行。

## 验证与合成测试夹具

```sh
python -B -m unittest discover -s tests -v
```

[tests/fixtures.py](tests/fixtures.py) 中的全部 `.class`、ELF64/ELF32 `.so`、文本 XML 与二进制 AXML 归档均为纯 Python 构造的**合成测试夹具**，不代表真实 Gradle/NDK 编译产物。

## 适用边界与诚实声明

- **仅限静态二进制对比**：`compatible`（退出码 `0`）仅表明静态二进制接口面兼容，**不证明**运行时行为正确、动态 `RegisterNatives` JNI 注册有效、ProGuard/R8 规则生效或真机运行验收通过。
- **纯 DEX 的 APK**：若归档仅包含 `classes*.dex` 而无 `classes.jar` 或 `.class`，`jvm_api` 会标记为 `not_applicable` 并附带说明，同时继续完成 `native_jni`、`page_size_16kb` 与二进制 AXML `manifest` 检查。

## 贡献与许可证

详见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CHANGELOG.md](CHANGELOG.md)。本项目基于 [MIT License](LICENSE) 开源（`Copyright (c) 2026 LeeJUNhao791`）。
