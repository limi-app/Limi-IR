use std::collections::BTreeSet;

use limi_ir_core::{
    IrAction, IrBundle, IrConflictPolicy, IrHostMatcher, IrModule, IrNetworkResolver,
    IrParamMatcher, IrParamTarget, IrRedirectExtractor, IrRule, IrRuleProvenance, IrSource,
    IrSourceExemption, IrUrlMatcher, LimiIrLinker, LimiIrRuntime, RuleOverrides, LIMI_IR_VERSION,
};
use url::Url;

fn http_schemes() -> BTreeSet<String> {
    ["http", "https"].into_iter().map(str::to_string).collect()
}

#[test]
fn ir_v1_json_wire_format_matches_kotlin_schema() {
    let module = IrModule {
        ir_version: LIMI_IR_VERSION,
        source: IrSource::Utm,
        upstream_version: "builtin".to_string(),
        groups: Vec::new(),
        rules: vec![IrRule {
            id: "utm:utm_source".to_string(),
            scope: IrUrlMatcher::Structured {
                schemes: vec!["https".to_string()],
                host: IrHostMatcher::Suffix {
                    suffix: "example.com".to_string(),
                },
                path_query_glob: Some("/p/*".to_string()),
                path_regex: None,
                query_regex: None,
                fragment_regex: None,
            },
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Exact {
                    name: "utm_source".to_string(),
                },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: IrSource::Utm.mask(),
            provenances: vec![IrRuleProvenance {
                source_bit: IrSource::Utm.bit(),
                group_key: None,
                default_enabled: true,
            }],
            priority: 0,
        }],
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    };

    let bundle = LimiIrLinker::link(vec![module]);
    let json = serde_json::to_string(&bundle).expect("serialize IrBundle");
    assert!(json.contains(r#""irVersion":1"#));
    assert!(json.contains(r#""kind":"structured""#));
    assert!(json.contains(r#""kind":"suffix""#));
    assert!(json.contains(r#""kind":"strip_param""#));
    assert!(json.contains(r#""kind":"exact""#));
    assert!(json.contains(r#""pathQueryGlob":"/p/*""#));

    let roundtrip: IrBundle = serde_json::from_str(&json).expect("deserialize IrBundle");
    assert_eq!(bundle, roundtrip);
}

#[test]
fn linker_deduplicates_identical_rules_and_merges_masks_and_provenances() {
    let make_mod = |source: IrSource| IrModule {
        ir_version: LIMI_IR_VERSION,
        source,
        upstream_version: "v1".to_string(),
        groups: Vec::new(),
        rules: vec![IrRule {
            id: format!("{}:fbclid", source.id()),
            scope: IrUrlMatcher::AnyUrl,
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Exact {
                    name: "FBCLID ".to_string(),
                },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: source.mask(),
            provenances: vec![IrRuleProvenance {
                source_bit: source.bit(),
                group_key: None,
                default_enabled: true,
            }],
            priority: 0,
        }],
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    };

    let bundle = LimiIrLinker::link(vec![
        make_mod(IrSource::Firefox),
        make_mod(IrSource::BraveQueryFilter),
    ]);
    assert_eq!(bundle.rules.len(), 1);
    assert_eq!(
        bundle.rules[0].source_mask,
        IrSource::Firefox.mask() | IrSource::BraveQueryFilter.mask()
    );
    assert_eq!(bundle.rules[0].provenances.len(), 2);
}

#[test]
fn conflict_policy_per_source_exact_vs_exemption_wins() {
    let ff = IrModule {
        ir_version: LIMI_IR_VERSION,
        source: IrSource::Firefox,
        upstream_version: "1".to_string(),
        groups: Vec::new(),
        rules: vec![IrRule {
            id: "ff:gclid".to_string(),
            scope: IrUrlMatcher::AnyUrl,
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Exact {
                    name: "gclid".to_string(),
                },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: IrSource::Firefox.mask(),
            provenances: vec![IrRuleProvenance {
                source_bit: IrSource::Firefox.bit(),
                group_key: None,
                default_enabled: true,
            }],
            priority: 0,
        }],
        source_exemptions: vec![IrSourceExemption {
            scope: IrUrlMatcher::Structured {
                schemes: Vec::new(),
                host: IrHostMatcher::Suffix {
                    suffix: "googleadservices.com".to_string(),
                },
                path_query_glob: None,
                path_regex: None,
                query_regex: None,
                fragment_regex: None,
            },
            source_mask: IrSource::Firefox.mask(),
        }],
        diagnostics: Vec::new(),
    };

    let brave = IrModule {
        ir_version: LIMI_IR_VERSION,
        source: IrSource::BraveQueryFilter,
        upstream_version: "1".to_string(),
        groups: Vec::new(),
        rules: vec![IrRule {
            id: "brave:gclid".to_string(),
            scope: IrUrlMatcher::AnyUrl,
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Exact {
                    name: "gclid".to_string(),
                },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: IrSource::BraveQueryFilter.mask(),
            provenances: vec![IrRuleProvenance {
                source_bit: IrSource::BraveQueryFilter.bit(),
                group_key: None,
                default_enabled: true,
            }],
            priority: 0,
        }],
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    };

    let runtime = LimiIrRuntime::new(LimiIrLinker::link(vec![ff, brave]));
    let url = "https://www.googleadservices.com/pagead?gclid=123&keep=1";
    let overrides = RuleOverrides::default();

    // Firefox alone exempts googleadservices.com
    let ff_only = runtime.clean_url_sync(
        url,
        IrSource::Firefox.mask(),
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(ff_only.cleaned_url, url);
    assert!(!ff_only.changed);

    // Firefox + Brave under PerSourceExact -> Brave still strips gclid
    let both = IrSource::Firefox.mask() | IrSource::BraveQueryFilter.mask();
    let exact = runtime.clean_url_sync(
        url,
        both,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(
        exact.cleaned_url,
        "https://www.googleadservices.com/pagead?keep=1"
    );

    // Firefox + Brave under ExemptionWins -> Firefox exemption protects gclid
    let exempt = runtime.clean_url_sync(
        url,
        both,
        &overrides,
        IrConflictPolicy::ExemptionWins,
        false,
    );
    assert_eq!(exempt.cleaned_url, url);
}

#[test]
fn preserves_schemeless_host_port_and_raw_query_encoding() {
    let utm = IrModule {
        ir_version: LIMI_IR_VERSION,
        source: IrSource::Utm,
        upstream_version: "builtin".to_string(),
        groups: Vec::new(),
        rules: vec![IrRule {
            id: "utm:utm_source".to_string(),
            scope: IrUrlMatcher::AnyUrl,
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Exact {
                    name: "utm_source".to_string(),
                },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: IrSource::Utm.mask(),
            provenances: vec![IrRuleProvenance {
                source_bit: IrSource::Utm.bit(),
                group_key: None,
                default_enabled: true,
            }],
            priority: 0,
        }],
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    };
    let runtime = LimiIrRuntime::new(LimiIrLinker::link(vec![utm]));
    let mask = IrSource::Utm.mask();
    let overrides = RuleOverrides::default();

    // Scheme-less host:port preserved cleanly
    let res1 = runtime.clean_url_sync(
        "localhost:8080/api?utm_source=test&a[0]=1",
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(res1.cleaned_url, "localhost:8080/api?a[0]=1");
    assert!(res1.changed);

    // Untouched URL with brackets is never needlessly re-encoded
    let untouched = "https://www.facebook.com/share?a[0]=1&b=hello%20world";
    let res2 = runtime.clean_url_sync(
        untouched,
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(res2.cleaned_url, untouched);
    assert!(!res2.changed);
}

#[test]
fn rejects_non_web_redirects_and_falls_back_on_redirect_cycles() {
    let mod_redir = IrModule {
        ir_version: LIMI_IR_VERSION,
        source: IrSource::BraveDebounce,
        upstream_version: "1".to_string(),
        groups: Vec::new(),
        rules: vec![
            IrRule {
                id: "entry".to_string(),
                scope: IrUrlMatcher::Structured {
                    schemes: Vec::new(),
                    host: IrHostMatcher::Exact {
                        host: "entry.example".to_string(),
                    },
                    path_query_glob: None,
                    path_regex: None,
                    query_regex: None,
                    fragment_regex: None,
                },
                excludes: Vec::new(),
                action: IrAction::UnwrapRedirect {
                    extractor: IrRedirectExtractor::QueryParam {
                        param: "to".to_string(),
                        base64_url: false,
                    },
                    allowed_schemes: http_schemes(),
                    preserve_outer_query: false,
                },
                source_mask: IrSource::BraveDebounce.mask(),
                provenances: vec![IrRuleProvenance {
                    source_bit: IrSource::BraveDebounce.bit(),
                    group_key: None,
                    default_enabled: true,
                }],
                priority: 100,
            },
            IrRule {
                id: "loop_a".to_string(),
                scope: IrUrlMatcher::Structured {
                    schemes: Vec::new(),
                    host: IrHostMatcher::Exact {
                        host: "loop-a.example".to_string(),
                    },
                    path_query_glob: None,
                    path_regex: None,
                    query_regex: None,
                    fragment_regex: None,
                },
                excludes: Vec::new(),
                action: IrAction::UnwrapRedirect {
                    extractor: IrRedirectExtractor::PathRegex {
                        pattern: "/(.*)".to_string(),
                        prepend_scheme: "https".to_string(),
                        template: Some("https://loop-b.example/$1".to_string()),
                    },
                    allowed_schemes: http_schemes(),
                    preserve_outer_query: false,
                },
                source_mask: IrSource::BraveDebounce.mask(),
                provenances: vec![IrRuleProvenance {
                    source_bit: IrSource::BraveDebounce.bit(),
                    group_key: None,
                    default_enabled: true,
                }],
                priority: 99,
            },
            IrRule {
                id: "loop_b".to_string(),
                scope: IrUrlMatcher::Structured {
                    schemes: Vec::new(),
                    host: IrHostMatcher::Exact {
                        host: "loop-b.example".to_string(),
                    },
                    path_query_glob: None,
                    path_regex: None,
                    query_regex: None,
                    fragment_regex: None,
                },
                excludes: Vec::new(),
                action: IrAction::UnwrapRedirect {
                    extractor: IrRedirectExtractor::PathRegex {
                        pattern: "/(.*)".to_string(),
                        prepend_scheme: "https".to_string(),
                        template: Some("https://loop-a.example/$1".to_string()),
                    },
                    allowed_schemes: http_schemes(),
                    preserve_outer_query: false,
                },
                source_mask: IrSource::BraveDebounce.mask(),
                provenances: vec![IrRuleProvenance {
                    source_bit: IrSource::BraveDebounce.bit(),
                    group_key: None,
                    default_enabled: true,
                }],
                priority: 98,
            },
        ],
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    };

    let runtime = LimiIrRuntime::new(LimiIrLinker::link(vec![mod_redir]));
    let mask = IrSource::BraveDebounce.mask();
    let overrides = RuleOverrides::default();

    // Non-web schemes rejected
    for unsafe_target in [
        "javascript%3Aalert(1)",
        "intent%3A%2F%2Fscan%2F%23Intent%3Bend",
        "mailto%3Auser%40example.com",
    ] {
        let input = format!("https://entry.example/?to={unsafe_target}");
        let res = runtime.clean_url_sync(
            &input,
            mask,
            &overrides,
            IrConflictPolicy::PerSourceExact,
            false,
        );
        assert_eq!(res.cleaned_url, input);
        assert!(!res.changed);
    }

    // True 2-node cycle falls back cleanly to original input URL
    let cyclic = "https://entry.example/?to=https%3A%2F%2Floop-a.example%2Fitem";
    let res = runtime.clean_url_sync(
        cyclic,
        mask,
        &overrides,
        IrConflictPolicy::PerSourceExact,
        false,
    );
    assert_eq!(res.cleaned_url, cyclic);
    assert!(!res.changed);
}

#[test]
fn hybrid_regex_handles_lookbehind_path_rewrite_and_network_resolver() {
    struct MockNet;
    impl IrNetworkResolver for MockNet {
        fn fetch_redirect_location(&self, url: &Url) -> Option<String> {
            if url.host_str() == Some("b23.tv") {
                Some("https://www.amazon.com/dp/B08N5WRWNW/ref=sr_1_1".to_string())
            } else {
                None
            }
        }
        fn fetch_body_text(&self, _url: &Url) -> Option<String> {
            None
        }
    }

    let module = IrModule {
        ir_version: LIMI_IR_VERSION,
        source: IrSource::Untracker,
        upstream_version: "1".to_string(),
        groups: Vec::new(),
        rules: vec![
            IrRule {
                id: "b23".to_string(),
                scope: IrUrlMatcher::Structured {
                    schemes: Vec::new(),
                    host: IrHostMatcher::Exact {
                        host: "b23.tv".to_string(),
                    },
                    path_query_glob: None,
                    path_regex: None,
                    query_regex: None,
                    fragment_regex: None,
                },
                excludes: Vec::new(),
                action: IrAction::UnwrapRedirect {
                    extractor: IrRedirectExtractor::NetworkLocation,
                    allowed_schemes: http_schemes(),
                    preserve_outer_query: false,
                },
                source_mask: IrSource::Untracker.mask(),
                provenances: vec![IrRuleProvenance {
                    source_bit: IrSource::Untracker.bit(),
                    group_key: None,
                    default_enabled: true,
                }],
                priority: 150_000,
            },
            IrRule {
                id: "amazon_ref_lookbehind".to_string(),
                scope: IrUrlMatcher::Structured {
                    schemes: Vec::new(),
                    host: IrHostMatcher::Suffix {
                        suffix: "amazon.com".to_string(),
                    },
                    path_query_glob: None,
                    path_regex: None,
                    query_regex: None,
                    fragment_regex: None,
                },
                excludes: Vec::new(),
                action: IrAction::PathRewrite {
                    pattern: r"(?<=/)ref=.+$".to_string(),
                    replacement: String::new(),
                    case_insensitive: true,
                },
                source_mask: IrSource::Untracker.mask(),
                provenances: vec![IrRuleProvenance {
                    source_bit: IrSource::Untracker.bit(),
                    group_key: None,
                    default_enabled: true,
                }],
                priority: 0,
            },
        ],
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    };

    let runtime = LimiIrRuntime::new(LimiIrLinker::link(vec![module]));
    let res = runtime.clean_url(
        "https://b23.tv/abc123",
        IrSource::Untracker.mask(),
        &RuleOverrides::default(),
        IrConflictPolicy::PerSourceExact,
        Some(&MockNet),
        true,
    );
    assert_eq!(res.cleaned_url, "https://www.amazon.com/dp/B08N5WRWNW/");
    assert!(res.changed);
    assert_eq!(res.traces.len(), 2);
}
