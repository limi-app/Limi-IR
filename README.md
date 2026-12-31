# Limi-IR

Cross-platform declarative URL-cleaning **Intermediate Representation (IR v1)**, on-device rule compilers, deduplicating linker, and indexed runtime written in Rust — designed to be shared as a subpackage (`git submodule` / native `.so` + C99 header) by both **Limi-Android** and **Limi-HarmonyOS**.

## Architecture

```
Upstream Sources (raw synced payloads on device)
  ├── Built-in UTM / UTM Enhanced
  ├── Mozilla Firefox Remote Settings (query-stripping)
  ├── Brave Adblock Lists (clean-urls, query-filter, debounce)
  ├── ClearURLs.xyz (data.minify.json — native per-provider rule groups)
  └── Untracker App (zhanghai/Untracker BuiltinRuleList.kt — zero-JS transpiler)
         │
         ▼  [limi-ir-adapters] On-device incremental per-source compilation
   Declarative IrModule (JSON-serializable, schema v1)
         │
         ▼  [limi-ir-core::LimiIrLinker] Canonicalize & deduplicate across sources
   Canonical IrBundle (merged sourceMask + full RuleProvenance)
         │
         ▼  [limi-ir-core::LimiIrRuntime]
            • Global O(1) exact-param & prefix tables
            • Host inverted index (exact / suffix / stem / global / fallback)
            • Per-(scope, excludes) CompiledScopeGroup with O(1) exact tables
            • Hybrid Regex engine: linear-time `regex` fast path + `fancy-regex` lookaround fallback
            • Strict http/https redirect allowlist + cycle fallback
         │
         ▼  [limi-ir-ffi] Panic-safe C99 ABI (`liblimi_ir_ffi.so` / `.a` + `include/limi_ir.h`)
            ├── Limi-Android (JNI / KMP cinterop + Ktor network callback)
            └── Limi-HarmonyOS (N-API / Cangjie `foreign func` + NetworkKit callback)
```

## Workspace Crates

| Crate | Purpose |
|---|---|
| `crates/limi-ir-core` | Declarative IR v1 schema (`irVersion = 1`, wire-compatible with Kotlin `LimiIr.kt`), `LimiIrLinker`, hybrid regex engine, and `LimiIrRuntime` |
| `crates/limi-ir-adapters` | On-device compilers for all 6 upstream rule formats + thread-safe incremental caching `LimiIrEngine` |
| `crates/limi-ir-ffi` | `cdylib` + `staticlib` + `rlib` C99 ABI (`include/limi_ir.h`) with platform HTTP callbacks for short-link expansion (`b23.tv`, `tb.cn`) |
| `crates/limi-ir-cli` | CLI tool (`limi-ir clean / compile / groups / bench`) |

## Using as a Submodule in Limi-Android / Limi-HarmonyOS

```bash
git submodule add https://github.com/limi-app/Limi-IR.git native/limi-ir
```

### Build `.so` for Android (via `cargo-ndk`)

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o ../androidApp/src/main/jniLibs \
  build --release -p limi-ir-ffi
```

### Build `.so` for HarmonyOS NEXT (OpenHarmony NDK)

```bash
rustup target add aarch64-unknown-linux-ohos x86_64-unknown-linux-ohos
# Configure OHOS clang linker in .cargo/config.toml (DevEco Studio SDK native/llvm)
cargo build --release -p limi-ir-ffi --target aarch64-unknown-linux-ohos
```

- **ArkTS / N-API**: Include `include/limi_ir.h`, link `liblimi_ir_ffi.so`, and expose async `TaskPool` wrappers via `libace_napi.z.so`.
- **Cangjie**: Bind `include/limi_ir.h` directly via `foreign func limi_ir_engine_clean_url_sync(...)`.

## Development & Verification

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
cargo run --release -p limi-ir-cli -- bench --rules-dir <DIR_WITH_LIVE_RULES>
```

## Upstream Rule Attributions

- **Mozilla Firefox Query Parameter Stripping** — MPL-2.0
- **Brave Adblock Lists** — MPL-2.0
- **ClearURLs.xyz** — LGPL-3.0
- **Untracker App (`zhanghai/Untracker`)** — Apache-2.0
