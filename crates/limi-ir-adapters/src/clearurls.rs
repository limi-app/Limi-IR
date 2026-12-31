use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use limi_ir_core::{
    is_valid_regex, IrAction, IrCompileDiagnostic, IrModule, IrParamMatcher, IrParamTarget,
    IrRedirectExtractor, IrRule, IrRuleGroupInfo, IrRuleProvenance, IrSource, IrUrlMatcher,
    LIMI_IR_VERSION,
};
use regex::Regex;
use serde::Deserialize;

use crate::deserialize_null_default;

const REDIRECT_BASE_PRIORITY: i32 = 100_000;

fn literal_param_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_-]+$").expect("valid literal param regex"))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearUrlsProvider {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub url_pattern: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub complete_provider: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rules: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub raw_rules: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub referral_marketing: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub exceptions: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub redirections: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ClearUrlsCatalog {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub providers: BTreeMap<String, ClearUrlsProvider>,
}

pub fn compile_clearurls_json(raw: &str, upstream_version: &str) -> IrModule {
    if raw.trim().is_empty() {
        return IrModule::empty(IrSource::ClearUrls);
    }
    match serde_json::from_str::<ClearUrlsCatalog>(raw) {
        Ok(catalog) => compile_clearurls_catalog(&catalog, upstream_version),
        Err(_) => IrModule::empty(IrSource::ClearUrls),
    }
}

pub fn compile_clearurls_catalog(catalog: &ClearUrlsCatalog, upstream_version: &str) -> IrModule {
    let source = IrSource::ClearUrls;
    let mut ir_rules = Vec::new();
    let mut groups = Vec::new();
    let mut diagnostics = Vec::new();
    let mut redirect_seq = 0i32;

    let mut allowed_http = BTreeSet::new();
    allowed_http.insert("http".to_string());
    allowed_http.insert("https".to_string());

    for (provider_name, provider) in &catalog.providers {
        if provider.complete_provider || provider.url_pattern.trim().is_empty() {
            continue;
        }
        if !is_valid_regex(&provider.url_pattern) {
            diagnostics.push(IrCompileDiagnostic {
                source_id: source.id().to_string(),
                group_key: Some(provider_name.clone()),
                message: format!("Invalid urlPattern regex: {}", provider.url_pattern),
            });
            continue;
        }

        let scope = IrUrlMatcher::FullRegex {
            pattern: provider.url_pattern.clone(),
            case_insensitive: true,
        };
        let excludes: Vec<IrUrlMatcher> = provider
            .exceptions
            .iter()
            .filter(|e| !e.trim().is_empty() && is_valid_regex(e))
            .map(|e| IrUrlMatcher::FullRegex {
                pattern: e.clone(),
                case_insensitive: true,
            })
            .collect();
        let provenance = vec![IrRuleProvenance {
            source_bit: source.bit(),
            group_key: Some(provider_name.clone()),
            default_enabled: true,
        }];

        let mut provider_rule_count = 0u32;

        // 1. Redirections
        for (idx, pattern) in provider.redirections.iter().enumerate() {
            if pattern.trim().is_empty() || !is_valid_regex(pattern) {
                continue;
            }
            ir_rules.push(IrRule {
                id: format!("clear_urls:{provider_name}:redirect:{idx}"),
                scope: scope.clone(),
                excludes: excludes.clone(),
                action: IrAction::UnwrapRedirect {
                    extractor: IrRedirectExtractor::UrlRegexCapture {
                        pattern: pattern.clone(),
                        recursive_percent_decode: true,
                    },
                    allowed_schemes: allowed_http.clone(),
                    preserve_outer_query: false,
                },
                source_mask: source.mask(),
                provenances: provenance.clone(),
                priority: REDIRECT_BASE_PRIORITY - redirect_seq,
            });
            redirect_seq += 1;
            provider_rule_count += 1;
        }

        // 2. Raw URL rewrites
        for (idx, pattern) in provider.raw_rules.iter().enumerate() {
            if pattern.trim().is_empty() || !is_valid_regex(pattern) {
                continue;
            }
            ir_rules.push(IrRule {
                id: format!("clear_urls:{provider_name}:raw:{idx}"),
                scope: scope.clone(),
                excludes: excludes.clone(),
                action: IrAction::RawRewrite {
                    pattern: pattern.clone(),
                    replacement: String::new(),
                    case_insensitive: true,
                },
                source_mask: source.mask(),
                provenances: provenance.clone(),
                priority: 0,
            });
            provider_rule_count += 1;
        }

        // 3. Query & fragment field rules (`rules` + `referralMarketing`)
        for (idx, pattern) in provider
            .rules
            .iter()
            .chain(provider.referral_marketing.iter())
            .enumerate()
        {
            if pattern.trim().is_empty() || !is_valid_regex(pattern) {
                continue;
            }
            let matcher = if literal_param_key_re().is_match(pattern) {
                IrParamMatcher::Exact {
                    name: pattern.to_lowercase(),
                }
            } else {
                IrParamMatcher::RegexParam {
                    pattern: pattern.clone(),
                    case_insensitive: true,
                }
            };
            ir_rules.push(IrRule {
                id: format!("clear_urls:{provider_name}:field:{idx}"),
                scope: scope.clone(),
                excludes: excludes.clone(),
                action: IrAction::StripParam {
                    matcher,
                    value_pattern: None,
                    target: IrParamTarget::Both,
                },
                source_mask: source.mask(),
                provenances: provenance.clone(),
                priority: 0,
            });
            provider_rule_count += 1;
        }

        if provider_rule_count > 0 {
            groups.push(IrRuleGroupInfo {
                source_id: source.id().to_string(),
                group_key: provider_name.clone(),
                name: provider_name.clone(),
                description: String::new(),
                default_enabled: true,
                rule_count: provider_rule_count,
                supported: true,
            });
        }
    }

    IrModule {
        ir_version: LIMI_IR_VERSION,
        source,
        upstream_version: upstream_version.to_string(),
        groups,
        rules: ir_rules,
        source_exemptions: Vec::new(),
        diagnostics,
    }
}
