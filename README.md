# Limi-IR

面向 **Limi-Android** 与 **Limi-HarmonyOS** 的跨平台 Rust 声明式 URL 清理中间表示（IR v1）与高性能运行时，可作为 Git 子模块或 C99 动态/静态库（`.so` / `.a`）接入。

## 模块结构

| 路径 | 说明 |
|---|---|
| `crates/limi-ir-core` | 声明式 IR v1 模型、跨源去重链接器（`LimiIrLinker`）、倒排索引与分组运行时（`LimiIrRuntime`） |
| `crates/limi-ir-adapters` | 六大规则源端侧编译器（内置 UTM、Firefox、Brave、ClearURLs、Untracker 零 JS 转译）与增量缓存引擎 |
| `crates/limi-ir-ffi` | Panic-safe C99 ABI（`cdylib` / `staticlib`），短链网络请求通过回调交由宿主平台处理 |
| `crates/limi-ir-cli` | 命令行与压测工具（`clean` / `compile` / `groups` / `bench`） |
| `include/limi_ir.h` | 配套 C99 头文件（适配 Android JNI / KMP cinterop 与 HarmonyOS N-API / 仓颉 FFI） |

## 接入与构建

```bash
# 作为子模块引入
git submodule add https://github.com/limi-app/Limi-IR.git native/limi-ir

# Android（cargo-ndk）
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o ../androidApp/src/main/jniLibs \
  build --release -p limi-ir-ffi

# HarmonyOS NEXT（需在 .cargo/config.toml 配置 OHOS NDK clang 链接器）
cargo build --release -p limi-ir-ffi --target aarch64-unknown-linux-ohos
```

## 测试

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## 致谢

本项目的云端规则来源于以下项目：

### Mozilla Firefox Query Parameter Stripping

- 规则来源：https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/query-stripping/records
- Mozilla Public License 2.0：https://www.mozilla.org/MPL/2.0/

### Brave Adblock Lists

- 规则来源：https://github.com/brave/adblock-lists
- Mozilla Public License 2.0：https://github.com/brave/adblock-lists/blob/master/LICENSE

### ClearURLs.xyz

- 规则来源：https://rules1.clearurls.xyz/data.minify.json
- 项目主页：https://clearurls.xyz
- GNU Lesser General Public License v3.0：https://gitlab.com/ClearURLs/ClearUrls/-/blob/master/LICENSE

### Untracker App

- 规则来源：https://raw.githubusercontent.com/zhanghai/Untracker/master/app/src/main/java/me/zhanghai/android/untracker/BuiltinRuleList.kt
- 项目主页：https://github.com/zhanghai/Untracker
- Apache License 2.0：https://github.com/zhanghai/Untracker/blob/master/LICENSE
