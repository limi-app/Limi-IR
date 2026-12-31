use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::model::{
    IrAction, IrBundle, IrCompileDiagnostic, IrHostMatcher, IrModule, IrModuleMeta, IrParamMatcher,
    IrRule, IrRuleGroupInfo, IrRuleProvenance, IrSourceExemption, IrUrlMatcher, LIMI_IR_VERSION,
};
use crate::regex_engine::normalize_portable_regex;

/// Pure Mid-End linker merging per-source declarative `IrModule`s into a canonical,
/// deduplicated `IrBundle`.
///
/// Rules with identical normalized `(scope, excludes, action)` collapse into a single `IrRule`
/// with combined `source_mask` and full `provenances`, preserving exact per-source and per-group
/// semantics without runtime overhead.
pub struct LimiIrLinker;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RuleDedupKey {
    scope: IrUrlMatcher,
    excludes: Vec<IrUrlMatcher>,
    action: IrAction,
}

struct RuleAccumulator {
    id: String,
    scope: IrUrlMatcher,
    excludes: Vec<IrUrlMatcher>,
    action: IrAction,
    source_mask: u32,
    priority: i32,
    provenances: Vec<IrRuleProvenance>,
    seen_provenances: BTreeSet<IrRuleProvenance>,
}

impl LimiIrLinker {
    pub fn link(modules: Vec<IrModule>) -> IrBundle {
        let mut module_meta = BTreeMap::<String, IrModuleMeta>::new();
        let mut groups_by_source = BTreeMap::<String, Vec<IrRuleGroupInfo>>::new();
        let mut diagnostics = Vec::<IrCompileDiagnostic>::new();

        let mut dedup_index = HashMap::<RuleDedupKey, usize>::new();
        let mut accumulators = Vec::<RuleAccumulator>::new();

        let mut exemption_index = HashMap::<IrUrlMatcher, usize>::new();
        let mut exemptions = Vec::<IrSourceExemption>::new();

        for module in modules {
            let source_id = module.source.id().to_string();
            module_meta.insert(
                source_id.clone(),
                IrModuleMeta {
                    source_id: source_id.clone(),
                    upstream_version: module.upstream_version,
                    raw_rule_count: module.rules.len() as u32,
                    group_count: module.groups.len() as u32,
                },
            );
            if !module.groups.is_empty() {
                groups_by_source.insert(source_id, module.groups);
            }
            diagnostics.extend(module.diagnostics);

            for exemption in module.source_exemptions {
                let canonical_scope = canonicalize_url_matcher(exemption.scope);
                if let Some(&idx) = exemption_index.get(&canonical_scope) {
                    exemptions[idx].source_mask |= exemption.source_mask;
                } else {
                    let idx = exemptions.len();
                    exemption_index.insert(canonical_scope.clone(), idx);
                    exemptions.push(IrSourceExemption {
                        scope: canonical_scope,
                        source_mask: exemption.source_mask,
                    });
                }
            }

            for rule in module.rules {
                let canonical_scope = canonicalize_url_matcher(rule.scope);
                let mut canonical_excludes: Vec<IrUrlMatcher> = rule
                    .excludes
                    .into_iter()
                    .map(canonicalize_url_matcher)
                    .collect();
                canonical_excludes.sort();
                canonical_excludes.dedup();

                let canonical_action = canonicalize_action(rule.action);
                let dedup_key = RuleDedupKey {
                    scope: canonical_scope.clone(),
                    excludes: canonical_excludes.clone(),
                    action: canonical_action.clone(),
                };

                let acc = if let Some(&idx) = dedup_index.get(&dedup_key) {
                    &mut accumulators[idx]
                } else {
                    let idx = accumulators.len();
                    dedup_index.insert(dedup_key, idx);
                    accumulators.push(RuleAccumulator {
                        id: rule.id,
                        scope: canonical_scope,
                        excludes: canonical_excludes,
                        action: canonical_action,
                        source_mask: 0,
                        priority: rule.priority,
                        provenances: Vec::new(),
                        seen_provenances: BTreeSet::new(),
                    });
                    &mut accumulators[idx]
                };

                acc.source_mask |= rule.source_mask;
                acc.priority = acc.priority.max(rule.priority);
                for prov in rule.provenances {
                    if acc.seen_provenances.insert(prov.clone()) {
                        acc.provenances.push(prov);
                    }
                }
            }
        }

        let final_rules = accumulators
            .into_iter()
            .map(|acc| IrRule {
                id: acc.id,
                scope: acc.scope,
                excludes: acc.excludes,
                action: acc.action,
                source_mask: acc.source_mask,
                provenances: acc.provenances,
                priority: acc.priority,
            })
            .collect();

        IrBundle {
            ir_version: LIMI_IR_VERSION,
            modules: module_meta,
            groups_by_source,
            rules: final_rules,
            source_exemptions: exemptions,
            diagnostics,
        }
    }
}

fn canonicalize_url_matcher(matcher: IrUrlMatcher) -> IrUrlMatcher {
    match matcher {
        IrUrlMatcher::AnyUrl => IrUrlMatcher::AnyUrl,
        IrUrlMatcher::Structured {
            schemes,
            host,
            path_query_glob,
            path_regex,
            query_regex,
            fragment_regex,
        } => {
            let mut norm_schemes: Vec<String> = schemes
                .into_iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty() && s != "*")
                .collect();
            norm_schemes.sort();
            norm_schemes.dedup();

            let norm_host = canonicalize_host_matcher(host);
            let norm_glob = path_query_glob.filter(|g| !g.is_empty() && g != "/*" && g != "*");

            if norm_schemes.is_empty()
                && norm_host == IrHostMatcher::AnyHost
                && norm_glob.is_none()
                && path_regex.is_none()
                && query_regex.is_none()
                && fragment_regex.is_none()
            {
                IrUrlMatcher::AnyUrl
            } else {
                IrUrlMatcher::Structured {
                    schemes: norm_schemes,
                    host: norm_host,
                    path_query_glob: norm_glob,
                    path_regex,
                    query_regex,
                    fragment_regex,
                }
            }
        }
        IrUrlMatcher::FullRegex {
            pattern,
            case_insensitive,
        } => {
            let normalized = normalize_portable_regex(&pattern);
            if normalized == ".*" || normalized == "^.*$" {
                IrUrlMatcher::AnyUrl
            } else {
                IrUrlMatcher::FullRegex {
                    pattern: normalized,
                    case_insensitive,
                }
            }
        }
    }
}

fn canonicalize_host_matcher(host: IrHostMatcher) -> IrHostMatcher {
    match host {
        IrHostMatcher::AnyHost => IrHostMatcher::AnyHost,
        IrHostMatcher::Exact { host } => IrHostMatcher::Exact {
            host: host.trim().to_lowercase(),
        },
        IrHostMatcher::Suffix { suffix } => IrHostMatcher::Suffix {
            suffix: suffix
                .trim()
                .to_lowercase()
                .trim_start_matches('.')
                .to_string(),
        },
        IrHostMatcher::Glob { pattern } => {
            let norm = pattern.trim().to_lowercase();
            if norm == "*" {
                IrHostMatcher::AnyHost
            } else if !norm.contains('*') {
                IrHostMatcher::Exact { host: norm }
            } else if let Some(rest) = norm.strip_prefix("*.") {
                if !rest.contains('*') {
                    IrHostMatcher::Suffix {
                        suffix: rest.to_string(),
                    }
                } else {
                    IrHostMatcher::Glob { pattern: norm }
                }
            } else {
                IrHostMatcher::Glob { pattern: norm }
            }
        }
        IrHostMatcher::RegexHost { pattern } => IrHostMatcher::RegexHost {
            pattern: normalize_portable_regex(&pattern),
        },
    }
}

fn canonicalize_action(action: IrAction) -> IrAction {
    match action {
        IrAction::StripParam {
            matcher,
            value_pattern,
            target,
        } => IrAction::StripParam {
            matcher: match matcher {
                IrParamMatcher::Exact { name } => IrParamMatcher::Exact {
                    name: name.trim().to_lowercase(),
                },
                IrParamMatcher::Prefix { value } => IrParamMatcher::Prefix {
                    value: value.trim().to_lowercase(),
                },
                IrParamMatcher::RegexParam {
                    pattern,
                    case_insensitive,
                } => IrParamMatcher::RegexParam {
                    pattern: normalize_portable_regex(&pattern),
                    case_insensitive,
                },
            },
            value_pattern: value_pattern.filter(|v| !v.is_empty()),
            target,
        },
        IrAction::RetainParams {
            retain_exact_keys,
            retain_key_regex,
            target,
        } => IrAction::RetainParams {
            retain_exact_keys: retain_exact_keys
                .into_iter()
                .map(|k| k.trim().to_lowercase())
                .filter(|k| !k.is_empty())
                .collect(),
            retain_key_regex: retain_key_regex.map(|r| normalize_portable_regex(&r)),
            target,
        },
        IrAction::RawRewrite {
            pattern,
            replacement,
            case_insensitive,
        } => IrAction::RawRewrite {
            pattern: normalize_portable_regex(&pattern),
            replacement,
            case_insensitive,
        },
        IrAction::PathRewrite {
            pattern,
            replacement,
            case_insensitive,
        } => IrAction::PathRewrite {
            pattern: normalize_portable_regex(&pattern),
            replacement,
            case_insensitive,
        },
        IrAction::HostRewrite {
            new_host,
            path_prefix,
        } => IrAction::HostRewrite {
            new_host: new_host.trim().to_lowercase(),
            path_prefix,
        },
        IrAction::UnwrapRedirect {
            extractor,
            allowed_schemes,
            preserve_outer_query,
        } => IrAction::UnwrapRedirect {
            extractor,
            allowed_schemes,
            preserve_outer_query,
        },
    }
}
