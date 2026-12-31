use std::collections::BTreeSet;

use limi_ir_core::{
    is_valid_regex, IrAction, IrCompileDiagnostic, IrHostMatcher, IrModule, IrParamMatcher,
    IrParamTarget, IrRedirectExtractor, IrRule, IrRuleProvenance, IrSource, IrUrlMatcher,
    LIMI_IR_VERSION,
};
use serde::Deserialize;

use crate::deserialize_null_default;

const DEBOUNCE_BASE_PRIORITY: i32 = 200_000;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BraveQueryRule {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub include: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub exclude: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub params: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BraveDebounceRule {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub include: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub param: Option<String>,
    #[serde(default)]
    pub prepend_scheme: Option<String>,
    #[serde(default)]
    pub redirect_url_template: Option<String>,
}

pub fn compile_brave_clean_urls_json(raw: &str, upstream_version: &str) -> IrModule {
    compile_brave_query_json(IrSource::BraveCleanUrls, raw, upstream_version)
}

pub fn compile_brave_query_filter_json(raw: &str, upstream_version: &str) -> IrModule {
    compile_brave_query_json(IrSource::BraveQueryFilter, raw, upstream_version)
}

pub fn compile_brave_query_rules(
    source: IrSource,
    rules: &[BraveQueryRule],
    upstream_version: &str,
) -> IrModule {
    let provenance = vec![IrRuleProvenance {
        source_bit: source.bit(),
        group_key: None,
        default_enabled: true,
    }];
    let mut ir_rules = Vec::new();

    for (rule_idx, rule) in rules.iter().enumerate() {
        let mut norm_params = Vec::new();
        let mut seen = BTreeSet::new();
        for p in &rule.params {
            let trimmed = p.trim().to_lowercase();
            if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                norm_params.push(trimmed);
            }
        }
        if norm_params.is_empty() {
            continue;
        }

        let includes: Vec<IrUrlMatcher> = rule
            .include
            .iter()
            .filter_map(|p| parse_url_pattern_to_ir(p))
            .collect();
        if includes.is_empty() {
            continue;
        }
        let excludes: Vec<IrUrlMatcher> = rule
            .exclude
            .iter()
            .filter_map(|p| parse_url_pattern_to_ir(p))
            .collect();

        for (inc_idx, inc_scope) in includes.into_iter().enumerate() {
            for param in &norm_params {
                ir_rules.push(IrRule {
                    id: format!("{}:{rule_idx}:{inc_idx}:{param}", source.id()),
                    scope: inc_scope.clone(),
                    excludes: excludes.clone(),
                    action: IrAction::StripParam {
                        matcher: IrParamMatcher::Exact {
                            name: param.clone(),
                        },
                        value_pattern: None,
                        target: IrParamTarget::Query,
                    },
                    source_mask: source.mask(),
                    provenances: provenance.clone(),
                    priority: 0,
                });
            }
        }
    }

    IrModule {
        ir_version: LIMI_IR_VERSION,
        source,
        upstream_version: upstream_version.to_string(),
        groups: Vec::new(),
        rules: ir_rules,
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    }
}

pub fn compile_brave_debounce_json(raw: &str, upstream_version: &str) -> IrModule {
    if raw.trim().is_empty() {
        return IrModule::empty(IrSource::BraveDebounce);
    }
    match serde_json::from_str::<Vec<BraveDebounceRule>>(raw) {
        Ok(rules) => compile_brave_debounce_rules(&rules, upstream_version),
        Err(_) => IrModule::empty(IrSource::BraveDebounce),
    }
}

pub fn compile_brave_debounce_rules(
    rules: &[BraveDebounceRule],
    upstream_version: &str,
) -> IrModule {
    let source = IrSource::BraveDebounce;
    let provenance = vec![IrRuleProvenance {
        source_bit: source.bit(),
        group_key: None,
        default_enabled: true,
    }];
    let mut ir_rules = Vec::new();
    let mut diagnostics = Vec::new();
    let mut redirect_seq = 0i32;

    for (rule_idx, rule) in rules.iter().enumerate() {
        let Some(action) = build_debounce_action(rule) else {
            if let Some(act) = rule.action.as_deref().filter(|s| !s.trim().is_empty()) {
                diagnostics.push(IrCompileDiagnostic {
                    source_id: source.id().to_string(),
                    group_key: None,
                    message: format!(
                        "Unsupported or incomplete debounce rule #{rule_idx} (action={act})"
                    ),
                });
            }
            continue;
        };

        let includes: Vec<IrUrlMatcher> = rule
            .include
            .iter()
            .filter_map(|p| parse_url_pattern_to_ir(p))
            .collect();
        if includes.is_empty() {
            continue;
        }
        let excludes: Vec<IrUrlMatcher> = rule
            .exclude
            .iter()
            .filter_map(|p| parse_url_pattern_to_ir(p))
            .collect();

        for (inc_idx, inc_scope) in includes.into_iter().enumerate() {
            ir_rules.push(IrRule {
                id: format!("{}:{rule_idx}:{inc_idx}", source.id()),
                scope: inc_scope,
                excludes: excludes.clone(),
                action: action.clone(),
                source_mask: source.mask(),
                provenances: provenance.clone(),
                priority: DEBOUNCE_BASE_PRIORITY - redirect_seq,
            });
            redirect_seq += 1;
        }
    }

    IrModule {
        ir_version: LIMI_IR_VERSION,
        source,
        upstream_version: upstream_version.to_string(),
        groups: Vec::new(),
        rules: ir_rules,
        source_exemptions: Vec::new(),
        diagnostics,
    }
}

fn compile_brave_query_json(source: IrSource, raw: &str, upstream_version: &str) -> IrModule {
    if raw.trim().is_empty() {
        return IrModule::empty(source);
    }
    match serde_json::from_str::<Vec<BraveQueryRule>>(raw) {
        Ok(rules) => compile_brave_query_rules(source, &rules, upstream_version),
        Err(_) => IrModule::empty(source),
    }
}

fn allowed_http_schemes() -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert("http".to_string());
    set.insert("https".to_string());
    set
}

fn build_debounce_action(rule: &BraveDebounceRule) -> Option<IrAction> {
    let action_raw = rule.action.as_deref()?.trim();
    if action_raw.is_empty() {
        return None;
    }
    let tokens: Vec<String> = action_raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if tokens.iter().any(|t| t == "redirect") {
        let param_name = rule
            .param
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        return Some(IrAction::UnwrapRedirect {
            extractor: IrRedirectExtractor::QueryParam {
                param: param_name.to_string(),
                base64_url: tokens.iter().any(|t| t == "base64"),
            },
            allowed_schemes: allowed_http_schemes(),
            preserve_outer_query: false,
        });
    }

    if tokens.len() == 1 && tokens[0] == "regex-path" {
        let pattern = rule.param.as_deref().filter(|s| !s.trim().is_empty())?;
        if !is_valid_regex(pattern) {
            return None;
        }
        let scheme = rule
            .prepend_scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("https");
        return Some(IrAction::UnwrapRedirect {
            extractor: IrRedirectExtractor::PathRegex {
                pattern: pattern.to_string(),
                prepend_scheme: scheme.to_string(),
                template: None,
            },
            allowed_schemes: allowed_http_schemes(),
            preserve_outer_query: true,
        });
    }

    if tokens.len() == 1 && tokens[0] == "regex-path-template" {
        let pattern = rule.param.as_deref().filter(|s| !s.trim().is_empty())?;
        let template = rule
            .redirect_url_template
            .as_deref()
            .filter(|s| !s.trim().is_empty())?;
        if !is_valid_regex(pattern) {
            return None;
        }
        return Some(IrAction::UnwrapRedirect {
            extractor: IrRedirectExtractor::PathRegex {
                pattern: pattern.to_string(),
                prepend_scheme: "https".to_string(),
                template: Some(template.to_string()),
            },
            allowed_schemes: allowed_http_schemes(),
            preserve_outer_query: true,
        });
    }

    None
}

/// Converts a Brave Chrome Match Pattern string (e.g. `*://*.amazon.co.jp/*`) into a declarative `IrUrlMatcher`.
pub fn parse_url_pattern_to_ir(pattern: &str) -> Option<IrUrlMatcher> {
    let trimmed = pattern.trim();
    let scheme_sep = trimmed.find("://")?;
    if scheme_sep == 0 {
        return None;
    }

    let scheme_pat = trimmed[..scheme_sep].to_ascii_lowercase();
    let schemes = if scheme_pat == "*" {
        Vec::new()
    } else {
        vec![scheme_pat]
    };

    let rest = &trimmed[scheme_sep + 3..];
    let (host_part, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host_pat = host_part.to_ascii_lowercase();
    if host_pat.is_empty() {
        return None;
    }

    let host_matcher = if host_pat == "*" {
        IrHostMatcher::AnyHost
    } else if !host_pat.contains('*') {
        IrHostMatcher::Exact { host: host_pat }
    } else if let Some(suffix) = host_pat.strip_prefix("*.") {
        if !suffix.contains('*') {
            IrHostMatcher::Suffix {
                suffix: suffix.to_string(),
            }
        } else {
            IrHostMatcher::Glob { pattern: host_pat }
        }
    } else {
        IrHostMatcher::Glob { pattern: host_pat }
    };

    let path_query_glob = if path_part.is_empty() || path_part == "/*" || path_part == "*" {
        None
    } else {
        Some(path_part.to_string())
    };

    if schemes.is_empty() && host_matcher == IrHostMatcher::AnyHost && path_query_glob.is_none() {
        Some(IrUrlMatcher::AnyUrl)
    } else {
        Some(IrUrlMatcher::Structured {
            schemes,
            host: host_matcher,
            path_query_glob,
            path_regex: None,
            query_regex: None,
            fragment_regex: None,
        })
    }
}
