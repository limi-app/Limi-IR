use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::Instant;

use limi_ir_adapters::{IrSourceInputs, LimiIrEngine};
use limi_ir_core::{IrConflictPolicy, IrSource, RuleOverrides};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }

    match args[0].as_str() {
        "clean" => cmd_clean(&args[1..]),
        "compile" => cmd_compile(&args[1..]),
        "groups" => cmd_groups(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_usage();
            process::exit(2);
        }
    }
}

fn print_usage() {
    eprintln!(
        "limi-ir — Limi Declarative IR v1 CLI\n\n\
         USAGE:\n\
           limi-ir clean [--rules-dir <DIR>] [--trace] <URL>\n\
           limi-ir compile --rules-dir <DIR>\n\
           limi-ir groups --rules-dir <DIR> <clear_urls|untracker>\n\
           limi-ir bench --rules-dir <DIR> [--iterations <N>]\n\n\
         EXPECTED FILES IN --rules-dir (all optional):\n\
           firefox.json, brave_clean_urls.json, brave_debounce.json,\n\
           brave_query_filter.json, clearurls.json, untracker.kt"
    );
}

fn load_inputs_from_dir(dir: &Path) -> IrSourceInputs {
    let read_opt = |name: &str| fs::read_to_string(dir.join(name)).unwrap_or_default();
    IrSourceInputs {
        firefox_json: read_opt("firefox.json"),
        brave_clean_urls_raw: read_opt("brave_clean_urls.json"),
        brave_debounce_raw: read_opt("brave_debounce.json"),
        brave_query_filter_raw: read_opt("brave_query_filter.json"),
        clear_urls_raw: read_opt("clearurls.json"),
        untracker_raw: read_opt("untracker.kt"),
        ..Default::default()
    }
}

fn all_sources_mask() -> u32 {
    IrSource::ALL.iter().fold(0u32, |acc, src| acc | src.mask())
}

fn cmd_clean(args: &[String]) {
    let mut rules_dir: Option<String> = None;
    let mut trace = false;
    let mut url: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rules-dir" => {
                i += 1;
                rules_dir = args.get(i).cloned();
            }
            "--trace" => trace = true,
            other => url = Some(other.to_string()),
        }
        i += 1;
    }

    let Some(url) = url else {
        eprintln!("Missing <URL>");
        process::exit(2);
    };

    let engine = LimiIrEngine::new();
    if let Some(dir) = rules_dir {
        engine.update_sources(load_inputs_from_dir(Path::new(&dir)));
    }

    let result = engine.clean_url_sync(
        &url,
        all_sources_mask(),
        &RuleOverrides::default(),
        IrConflictPolicy::PerSourceExact,
        trace,
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&result).expect("serialize IrCleanResult")
    );
}

fn cmd_compile(args: &[String]) {
    let dir = require_flag(args, "--rules-dir");
    let engine = LimiIrEngine::new();
    let t0 = Instant::now();
    engine.update_sources(load_inputs_from_dir(Path::new(&dir)));
    let elapsed = t0.elapsed();
    let bundle = engine.export_bundle();
    eprintln!(
        "Compiled & linked {} rules, {} exemptions, {} diagnostics in {:.2} ms",
        bundle.rules.len(),
        bundle.source_exemptions.len(),
        bundle.diagnostics.len(),
        elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "{}",
        serde_json::to_string(&bundle).expect("serialize IrBundle")
    );
}

fn cmd_groups(args: &[String]) {
    let dir = require_flag(args, "--rules-dir");
    let source_id = args
        .iter()
        .rev()
        .find(|a| !a.starts_with("--") && a.as_str() != dir)
        .map(String::as_str)
        .unwrap_or("untracker");

    let engine = LimiIrEngine::new();
    engine.update_sources(load_inputs_from_dir(Path::new(&dir)));
    let groups = engine.groups_for_source(source_id);
    println!(
        "{}",
        serde_json::to_string_pretty(&groups).expect("serialize groups")
    );
}

fn cmd_bench(args: &[String]) {
    let dir = require_flag(args, "--rules-dir");
    let iterations: usize = args
        .windows(2)
        .find(|w| w[0] == "--iterations")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(1000);

    let inputs = load_inputs_from_dir(Path::new(&dir));
    let engine = LimiIrEngine::new();
    let t_compile = Instant::now();
    engine.update_sources(inputs);
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1000.0;
    let runtime = engine.runtime();
    let bundle = runtime.bundle();

    let urls = [
        "https://www.bilibili.com/video/BV1xx411c7mD?p=1&vd_source=abc&spm_id_from=333.1007&share_source=copy_web&t=30",
        "https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?tag=abc-20&utm_source=x&qid=12345&keywords=rust",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=abcdef&feature=share&t=42",
        "https://x.com/rustlang/status/123456789?s=20&t=xyz&utm_medium=social",
        "https://www.facebook.com/share/p/123?__cft__[0]=abc&fbclid=xyz&keep=1",
        "https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Farticle%3Futm_campaign%3Dspring%26id%3D42&sa=D",
        "https://github.com/limi-app/Limi-IR?utm_source=readme&fbclid=123&tab=readme-ov-file",
        "https://www.xiaohongshu.com/explore/65a1b2c3?xsec_source=pc_feed&share_from_user_hidden=true",
        "https://www.zhihu.com/question/123456/answer/789012?utm_psn=abc&utm_id=0",
        "https://news.ycombinator.com/item?id=42424242",
    ];

    let mask = all_sources_mask();
    let overrides = RuleOverrides::default();

    // Warmup lazy regexes
    for u in &urls {
        let _ =
            runtime.clean_url_sync(u, mask, &overrides, IrConflictPolicy::PerSourceExact, false);
    }

    let t_run = Instant::now();
    let mut changed_count = 0usize;
    for i in 0..iterations {
        let u = urls[i % urls.len()];
        let res =
            runtime.clean_url_sync(u, mask, &overrides, IrConflictPolicy::PerSourceExact, false);
        if res.changed {
            changed_count += 1;
        }
    }
    let run_ms = t_run.elapsed().as_secs_f64() * 1000.0;

    println!("=== Limi-IR Rust Benchmark ===");
    println!(
        "Linked rules  : {} (modules: {}, exemptions: {}, diagnostics: {})",
        bundle.rules.len(),
        bundle.modules.len(),
        bundle.source_exemptions.len(),
        bundle.diagnostics.len()
    );
    println!("Compile+Index : {compile_ms:.2} ms");
    println!(
        "Clean {iterations} URLs: {run_ms:.2} ms ({:.2} µs/URL, changed={changed_count})",
        (run_ms * 1000.0) / iterations as f64
    );
}

fn require_flag(args: &[String], flag: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| {
            eprintln!("Missing required flag {flag}");
            process::exit(2);
        })
}
