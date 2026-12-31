use std::env;
use std::fs;
use std::path::PathBuf;

use limi_ir_adapters::{
    compile_brave_clean_urls_json, compile_brave_debounce_json, compile_clearurls_json,
    compile_firefox_json, compile_untracker_kotlin, utm_enhanced_module, utm_module,
    IrSourceInputs, LimiIrEngine,
};
use limi_ir_core::{
    IrConflictPolicy, IrNetworkResolver, IrSource, LimiIrLinker, LimiIrRuntime, RuleOverrides, Url,
};

fn load_real_untracker_fixture() -> String {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture = manifest.join("../../tests/fixtures/BuiltinRuleList.kt");
    fs::read_to_string(&fixture).expect("load tests/fixtures/BuiltinRuleList.kt")
}

#[test]
fn compiles_all_declarative_rules_from_real_untracker_corpus() {
    let source = load_real_untracker_fixture();
    let module = compile_untracker_kotlin(&source, "fixture");

    assert_eq!(module.groups.len(), 30, "expected all 30 Untracker groups");
    let supported: Vec<_> = module.groups.iter().filter(|g| g.supported).collect();
    let unsupported: Vec<_> = module.groups.iter().filter(|g| !g.supported).collect();

    assert!(
        supported.len() >= 28,
        "expected >=28 supported groups, got {} (unsupported: {:?})",
        supported.len(),
        unsupported.iter().map(|g| &g.name).collect::<Vec<_>>()
    );
    assert!(
        unsupported.iter().any(|g| g.name.contains("Bilibili BV")),
        "Bilibili BV BigInt rule should be flagged unsupported"
    );
    assert!(!module.diagnostics.is_empty());

    // CRLF invariance
    let crlf_mod = compile_untracker_kotlin(&source.replace('\n', "\r\n"), "fixture");
    assert_eq!(module.groups.len(), crlf_mod.groups.len());
    assert_eq!(module.rules.len(), crlf_mod.rules.len());

    // Corrupted HTML payload tolerance
    let html_mod = compile_untracker_kotlin("<html><body>429 Too Many Requests</body></html>", "");
    assert!(html_mod.groups.is_empty());
    assert!(html_mod.rules.is_empty());
}

#[test]
fn real_untracker_rules_clean_bilibili_amazon_youtube_google_reddit_and_short_links() {
    struct MockShortLinks;
    impl IrNetworkResolver for MockShortLinks {
        fn fetch_redirect_location(&self, url: &Url) -> Option<String> {
            match url.host_str() {
                Some("b23.tv") => Some(
                    "https://www.bilibili.com/video/BV1xx411c7mD?spm_id_from=333.1007&vd_source=abc&p=1&t=42"
                        .to_string(),
                ),
                _ => None,
            }
        }
        fn fetch_body_text(&self, url: &Url) -> Option<String> {
            if url.host_str() == Some("m.tb.cn") {
                Some("<html><script>var url = 'https://item.taobao.com/item.htm?id=123456&spm=a1z10&ut_sk=xyz';</script></html>".to_string())
            } else {
                None
            }
        }
    }

    let source = load_real_untracker_fixture();
    let module = compile_untracker_kotlin(&source, "fixture");
    let runtime = LimiIrRuntime::new(LimiIrLinker::link(vec![module.clone()]));
    let mask = IrSource::Untracker.mask();
    let overrides = RuleOverrides::default();

    // 1. Bilibili tracking params + p=1 removed, t=30 kept
    let bili = runtime.clean_url_sync(
        "https://www.bilibili.com/video/BV1xx411c7mD?p=1&t=30&vd_source=abc&spm_id_from=333.1007&share_source=copy_web",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(
        bili.cleaned_url,
        "https://www.bilibili.com/video/BV1xx411c7mD?t=30"
    );

    // 2. Bilibili p=2 preserved
    let bili_p2 = runtime.clean_url_sync(
        "https://www.bilibili.com/video/BV1xx411c7mD?p=2&vd_source=abc",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(
        bili_p2.cleaned_url,
        "https://www.bilibili.com/video/BV1xx411c7mD?p=2"
    );

    // 3. Amazon lookbehind path rewrite `(?<=/)ref=.+$` + query clean
    let amzn = runtime.clean_url_sync(
        "https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1?qid=12345&sr=8-1",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(amzn.cleaned_url, "https://www.amazon.com/dp/B08N5WRWNW/");

    // 4. YouTube si/feature stripped, v & t kept
    let yt = runtime.clean_url_sync(
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=tracking&feature=share&t=42",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(
        yt.cleaned_url,
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42"
    );

    // 5. Google Search retains `q` with Unicode intact
    let goog = runtime.clean_url_sync(
        "https://www.google.com/search?q=%E4%BD%A0%E5%A5%BD&sca_esv=abc&source=hp&ei=xyz",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(
        goog.cleaned_url,
        "https://www.google.com/search?q=%E4%BD%A0%E5%A5%BD"
    );

    // 6. Network short link b23.tv -> cleans destination Bilibili tracking params too!
    let b23 = runtime.clean_url(
        "https://b23.tv/abc123",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        Some(&MockShortLinks),
        false,
    );
    assert_eq!(
        b23.cleaned_url,
        "https://www.bilibili.com/video/BV1xx411c7mD?t=42"
    );

    // 7. Network body regex tb.cn -> cleans destination Taobao tracking params!
    let tb = runtime.clean_url(
        "https://m.tb.cn/h.5abc123",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        Some(&MockShortLinks),
        false,
    );
    assert_eq!(tb.cleaned_url, "https://item.taobao.com/item.htm?id=123456");

    // 8. Default-off rule group (Reddit -> old.reddit.com) respects RuleOverrides!
    let reddit_group = module
        .groups
        .iter()
        .find(|g| !g.default_enabled && g.name.to_lowercase().contains("reddit"))
        .expect("default-off Reddit group");
    let reddit_url = "https://www.reddit.com/r/rust/comments/abc/title/";
    let default_res = runtime.clean_url_sync(
        reddit_url,
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(default_res.cleaned_url, reddit_url);

    let mut enabled_overrides = RuleOverrides::default();
    enabled_overrides.set_group_enabled(
        &reddit_group.source_id,
        &reddit_group.group_key,
        reddit_group.default_enabled,
        true,
    );
    let enabled_res = runtime.clean_url_sync(
        reddit_url,
        mask,
        &enabled_overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert!(enabled_res.cleaned_url.contains("old.reddit.com"));
}

#[test]
fn firefox_brave_clearurls_adapters_and_engine_caching_work_end_to_end() {
    let ff_json = r#"{
        "data": [
            {"stripList": ["gclid", "fbclid"], "allowList": ["googleadservices.com"], "last_modified": 1700000000},
            {"stripList": ["deleted_param"], "deleted": true, "last_modified": 1700000001}
        ]
    }"#;
    let brave_clean = r#"[
        {"include": ["*://*.example.com/*"], "exclude": ["*://keep.example.com/*"], "params": ["ref", "fbclid"]}
    ]"#;
    let brave_debounce = r#"[
        {"include": ["*://l.facebook.com/*"], "exclude": [], "action": "redirect", "param": "u"}
    ]"#;
    let clearurls = r#"{
        "providers": {
            "globalRules": {
                "urlPattern": ".*",
                "rules": ["utm_source", "yclid"],
                "exceptions": ["^https?://exempt\\.example"]
            },
            "blocked": {
                "urlPattern": ".*",
                "completeProvider": true,
                "rules": ["keep"]
            }
        }
    }"#;

    // Individual adapter sanity
    let ff_mod = compile_firefox_json(ff_json);
    assert_eq!(ff_mod.rules.len(), 2);
    assert_eq!(ff_mod.source_exemptions.len(), 1);
    assert_eq!(
        compile_brave_clean_urls_json(brave_clean, "").rules.len(),
        2
    );
    assert_eq!(
        compile_brave_debounce_json(brave_debounce, "").rules.len(),
        1
    );
    let cu_mod = compile_clearurls_json(clearurls, "");
    assert_eq!(cu_mod.groups.len(), 1);
    assert_eq!(cu_mod.groups[0].group_key, "globalRules");

    // Engine integration + overrides + malformed resilience
    let engine = LimiIrEngine::new();
    engine.update_sources(IrSourceInputs {
        firefox_json: ff_json.to_string(),
        brave_clean_urls_raw: brave_clean.to_string(),
        brave_debounce_raw: brave_debounce.to_string(),
        clear_urls_raw: clearurls.to_string(),
        untracker_raw: load_real_untracker_fixture(),
        ..Default::default()
    });

    assert_eq!(engine.groups_for_source("clear_urls").len(), 1);
    assert_eq!(engine.groups_for_source("untracker").len(), 30);

    let all_mask = IrSource::ALL.iter().fold(0u32, |acc, s| acc | s.mask());
    let wrapped = "https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.example.com%2Fp%3Fref%3D1%26yclid%3D2%26keep%3D3";
    let res = engine.clean_url_sync(
        wrapped,
        all_mask,
        &RuleOverrides::default(),
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(res.cleaned_url, "https://www.example.com/p?keep=3");

    // Disable clear_urls:globalRules -> yclid stays while ref is still stripped by Brave
    let mut ov = RuleOverrides::default();
    ov.set_group_enabled("clear_urls", "globalRules", true, false);
    let res2 = engine.clean_url_sync(
        "https://www.example.com/p?ref=1&yclid=2&keep=3",
        IrSource::BraveCleanUrls.mask() | IrSource::ClearUrls.mask(),
        &ov,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(res2.cleaned_url, "https://www.example.com/p?yclid=2&keep=3");

    // Builtin sanity
    assert_eq!(utm_module().rules.len(), 5);
    assert_eq!(utm_enhanced_module().rules.len(), 1);
}

#[test]
fn optional_live_six_source_corpus_verification() {
    let Ok(dir) = env::var("LIMI_LIVE_RULES_DIR") else {
        return;
    };
    let root = PathBuf::from(dir);
    let read = |name: &str| fs::read_to_string(root.join(name)).expect("read live rule file");

    let engine = LimiIrEngine::new();
    engine.update_sources(IrSourceInputs {
        firefox_json: read("firefox.json"),
        brave_clean_urls_raw: read("brave_clean_urls.json"),
        brave_debounce_raw: read("brave_debounce.json"),
        brave_query_filter_raw: read("brave_query_filter.json"),
        clear_urls_raw: read("clearurls.json"),
        untracker_raw: read("untracker.kt"),
        ..Default::default()
    });

    let bundle = engine.export_bundle();
    assert!(bundle.rules.len() > 5000, "expected >5000 linked rules");
    assert!(engine.groups_for_source("clear_urls").len() >= 150);
    assert!(engine.groups_for_source("untracker").len() >= 25);

    let all_mask = IrSource::ALL.iter().fold(0u32, |acc, s| acc | s.mask());
    let cleaned = engine.clean_url_sync(
        "https://www.bilibili.com/video/BV1xx411c7mD?p=1&vd_source=abc&spm_id_from=333&utm_source=x&t=20",
        all_mask,
        &RuleOverrides::default(),
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(
        cleaned.cleaned_url,
        "https://www.bilibili.com/video/BV1xx411c7mD?t=20"
    );
}
