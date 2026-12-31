use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use regex::Regex;
use url::Url;

use crate::model::{
    IrAction, IrAppliedRuleTrace, IrBundle, IrCleanResult, IrConflictPolicy, IrHostMatcher,
    IrParamMatcher, IrRedirectExtractor, IrRule, IrSource, IrSourceExemption, IrUrlMatcher,
    RuleOverrides,
};
use crate::regex_engine::CompiledRegex;
use crate::url_util::{
    apply_original_scheme_style, decode_base64_url, ensure_url_scheme,
    find_query_param_ignore_case, has_url_scheme, recursive_percent_decode, resolve_redirect,
    split_raw_query_pairs,
};

const MAX_REDIRECT_HOPS: usize = 8;

/// Optional platform I/O hook for network-backed redirect expansion (`b23.tv`, `tb.cn`, etc.).
///
/// Android (Ktor/OkHttp) and HarmonyOS (`@kit.NetworkKit` / Cangjie HTTP) supply this
/// callback so `limi-ir-core` stays zero-HTTP-dependency and tiny in `.so` footprint.
pub trait IrNetworkResolver: Send + Sync {
    /// Performs a single non-redirecting HTTP GET and returns the `Location` header if 3xx.
    fn fetch_redirect_location(&self, url: &Url) -> Option<String>;

    /// Fetches the HTTP response body text (used by `NetworkBodyRegex`, e.g. `tb.cn`).
    fn fetch_body_text(&self, url: &Url) -> Option<String>;
}

/// Pure Back-End Runtime that materializes a declarative `IrBundle` into:
/// 1. Global O(1) exact-parameter maps & prefix strips (for unscoped rules without excludes)
/// 2. Host inverted indexes (`exact`, `suffix`, `stem`, `global`, `fallback`)
/// 3. Per-`(scope, excludes)` `CompiledScopeGroup`s so shared URL/exception matchers (e.g.
///    ClearURLs `globalRules`'s 48 exceptions) evaluate at most **once** per URL, with O(1)
///    exact-parameter maps inside every matched group.
///
/// Completely immutable and `Send + Sync` after construction (regexes initialize lazily
/// via `OnceLock`).
pub struct LimiIrRuntime {
    bundle: IrBundle,

    global_exact_query: HashMap<String, Vec<Arc<CompiledRule>>>,
    global_exact_fragment: HashMap<String, Vec<Arc<CompiledRule>>>,
    global_prefix_rules: Vec<Arc<CompiledRule>>,

    host_exact_buckets: HashMap<String, RuntimeBucket>,
    host_suffix_buckets: HashMap<String, RuntimeBucket>,
    host_stem_buckets: HashMap<String, RuntimeBucket>,
    global_bucket: RuntimeBucket,
    fallback_bucket: RuntimeBucket,

    exemption_exact_buckets: HashMap<String, Vec<CompiledExemption>>,
    exemption_suffix_buckets: HashMap<String, Vec<CompiledExemption>>,
    exemption_fallback: Vec<CompiledExemption>,
}

impl LimiIrRuntime {
    pub fn new(bundle: IrBundle) -> Self {
        let mut global_exact_query: HashMap<String, Vec<Arc<CompiledRule>>> = HashMap::new();
        let mut global_exact_fragment: HashMap<String, Vec<Arc<CompiledRule>>> = HashMap::new();
        let mut global_prefix_rules: Vec<Arc<CompiledRule>> = Vec::new();

        let mut host_exact_buckets: HashMap<String, RuntimeBucket> = HashMap::new();
        let mut host_suffix_buckets: HashMap<String, RuntimeBucket> = HashMap::new();
        let mut host_stem_buckets: HashMap<String, RuntimeBucket> = HashMap::new();
        let mut global_bucket = RuntimeBucket::default();
        let mut fallback_bucket = RuntimeBucket::default();

        let mut exemption_exact_buckets: HashMap<String, Vec<CompiledExemption>> = HashMap::new();
        let mut exemption_suffix_buckets: HashMap<String, Vec<CompiledExemption>> = HashMap::new();
        let mut exemption_fallback: Vec<CompiledExemption> = Vec::new();

        for exemption in &bundle.source_exemptions {
            let compiled = CompiledExemption::new(exemption.clone());
            match &exemption.scope {
                IrUrlMatcher::Structured { host, .. } => match host {
                    IrHostMatcher::Exact { host } => {
                        exemption_exact_buckets
                            .entry(host.clone())
                            .or_default()
                            .push(compiled);
                    }
                    IrHostMatcher::Suffix { suffix } => {
                        exemption_suffix_buckets
                            .entry(suffix.clone())
                            .or_default()
                            .push(compiled);
                    }
                    _ => exemption_fallback.push(compiled),
                },
                _ => exemption_fallback.push(compiled),
            }
        }

        let mut scope_group_index: HashMap<ScopeKey, usize> = HashMap::new();
        let mut scope_groups: Vec<CompiledScopeGroup> = Vec::new();

        for rule in &bundle.rules {
            let compiled = Arc::new(CompiledRule::new(rule.clone()));

            // Fast path: global exact/prefix StripParam with no excludes and no valuePattern
            if rule.scope == IrUrlMatcher::AnyUrl && rule.excludes.is_empty() {
                if let IrAction::StripParam {
                    matcher,
                    value_pattern: None,
                    target,
                } = &rule.action
                {
                    match matcher {
                        IrParamMatcher::Exact { name } => {
                            if target.includes_query() {
                                global_exact_query
                                    .entry(name.clone())
                                    .or_default()
                                    .push(Arc::clone(&compiled));
                            }
                            if target.includes_fragment() {
                                global_exact_fragment
                                    .entry(name.clone())
                                    .or_default()
                                    .push(compiled);
                            }
                            continue;
                        }
                        IrParamMatcher::Prefix { .. } => {
                            global_prefix_rules.push(compiled);
                            continue;
                        }
                        IrParamMatcher::RegexParam { .. } => {}
                    }
                }
            }

            let scope_key = ScopeKey {
                scope: rule.scope.clone(),
                excludes: rule.excludes.clone(),
            };
            let group = if let Some(&idx) = scope_group_index.get(&scope_key) {
                &mut scope_groups[idx]
            } else {
                let idx = scope_groups.len();
                scope_group_index.insert(scope_key, idx);
                scope_groups.push(CompiledScopeGroup::new(
                    idx,
                    rule.scope.clone(),
                    rule.excludes.clone(),
                ));
                &mut scope_groups[idx]
            };
            group.add(compiled);
        }

        for mut group in scope_groups {
            group.finalize_order();
            let index_targets = extract_index_keys(&group.scope);
            let group_arc = Arc::new(group);
            if index_targets.is_empty() {
                fallback_bucket.add_group(group_arc);
            } else {
                for target in index_targets {
                    match target {
                        IndexKey::Global => global_bucket.add_group(Arc::clone(&group_arc)),
                        IndexKey::Exact(host) => host_exact_buckets
                            .entry(host)
                            .or_default()
                            .add_group(Arc::clone(&group_arc)),
                        IndexKey::Suffix(suffix) => host_suffix_buckets
                            .entry(suffix)
                            .or_default()
                            .add_group(Arc::clone(&group_arc)),
                        IndexKey::Stem(stem) => host_stem_buckets
                            .entry(stem)
                            .or_default()
                            .add_group(Arc::clone(&group_arc)),
                    }
                }
            }
        }

        Self {
            bundle,
            global_exact_query,
            global_exact_fragment,
            global_prefix_rules,
            host_exact_buckets,
            host_suffix_buckets,
            host_stem_buckets,
            global_bucket,
            fallback_bucket,
            exemption_exact_buckets,
            exemption_suffix_buckets,
            exemption_fallback,
        }
    }

    pub fn bundle(&self) -> &IrBundle {
        &self.bundle
    }

    /// Pure local URL cleaning (runs all local rules; skips network-backed short links).
    pub fn clean_url_sync(
        &self,
        url_str: &str,
        active_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        collect_trace: bool,
    ) -> IrCleanResult {
        self.clean_url_internal(
            url_str,
            active_mask,
            overrides,
            conflict_policy,
            None,
            collect_trace,
        )
    }

    /// Full URL cleaning supporting both local rules and platform-provided network redirects.
    pub fn clean_url(
        &self,
        url_str: &str,
        active_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        network_resolver: Option<&dyn IrNetworkResolver>,
        collect_trace: bool,
    ) -> IrCleanResult {
        self.clean_url_internal(
            url_str,
            active_mask,
            overrides,
            conflict_policy,
            network_resolver,
            collect_trace,
        )
    }

    fn clean_url_internal(
        &self,
        url_str: &str,
        active_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        network_resolver: Option<&dyn IrNetworkResolver>,
        collect_trace: bool,
    ) -> IrCleanResult {
        if url_str.trim().is_empty() || active_mask == 0 {
            return IrCleanResult {
                cleaned_url: url_str.to_string(),
                changed: false,
                traces: Vec::new(),
            };
        }

        let had_scheme = has_url_scheme(url_str);
        let ensured = ensure_url_scheme(url_str);
        let Ok(initial_url) = Url::parse(&ensured) else {
            return IrCleanResult {
                cleaned_url: url_str.to_string(),
                changed: false,
                traces: Vec::new(),
            };
        };

        let mut traces = if collect_trace {
            Some(Vec::new())
        } else {
            None
        };

        // Stage 1: local (+ optional network) redirect fixpoint loop
        let (after_redirect, redirected) = self.run_redirects(
            initial_url,
            active_mask,
            overrides,
            conflict_policy,
            network_resolver,
            &mut traces,
        );

        // Stage 2: host / path / raw rewrites
        let (after_rewrites, rewrote) = self.run_rewrites(
            after_redirect,
            active_mask,
            overrides,
            conflict_policy,
            &mut traces,
        );

        // Stage 3: single-pass query & fragment filtering
        let (final_url, params_changed) = self.run_param_and_fragment_rules(
            after_rewrites,
            active_mask,
            overrides,
            conflict_policy,
            &mut traces,
        );

        if !redirected && !rewrote && !params_changed {
            return IrCleanResult {
                cleaned_url: url_str.to_string(),
                changed: false,
                traces: traces.unwrap_or_default(),
            };
        }

        let styled = apply_original_scheme_style(final_url.as_str(), had_scheme);
        let cleaned_url = if styled.is_empty() {
            url_str.to_string()
        } else {
            styled
        };
        let changed = cleaned_url != url_str;
        IrCleanResult {
            cleaned_url,
            changed,
            traces: traces.unwrap_or_default(),
        }
    }

    fn run_redirects(
        &self,
        initial: Url,
        active_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        network_resolver: Option<&dyn IrNetworkResolver>,
        traces: &mut Option<Vec<IrAppliedRuleTrace>>,
    ) -> (Url, bool) {
        let mut current = initial.clone();
        let mut visited = HashSet::with_capacity(MAX_REDIRECT_HOPS + 1);
        visited.insert(current.as_str().to_string());
        let mut any_redirect = false;

        for _ in 0..MAX_REDIRECT_HOPS {
            let current_str = current.as_str().to_string();
            let exempt_mask = self.compute_source_exempt_mask(&current, &current_str, active_mask);

            let local_next = self.find_next_local_redirect(
                &current,
                &current_str,
                active_mask,
                exempt_mask,
                overrides,
                conflict_policy,
                traces,
            );

            let next = match local_next {
                Some(target) => Some(target),
                None => network_resolver.and_then(|resolver| {
                    self.find_next_network_redirect(
                        &current,
                        &current_str,
                        active_mask,
                        exempt_mask,
                        overrides,
                        conflict_policy,
                        resolver,
                        traces,
                    )
                }),
            };

            let Some(next_url) = next else {
                return (current, any_redirect);
            };
            if !visited.insert(next_url.as_str().to_string()) {
                // Redirect cycle detected -> safely fall back to original input URL.
                return (initial, false);
            }
            current = next_url;
            any_redirect = true;
        }
        (current, any_redirect)
    }

    #[allow(clippy::too_many_arguments)]
    fn find_next_local_redirect(
        &self,
        url: &Url,
        url_str: &str,
        active_mask: u32,
        exempt_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        traces: &mut Option<Vec<IrAppliedRuleTrace>>,
    ) -> Option<Url> {
        let host_lower = url_host_lower(url);
        let buckets = self.collect_candidate_buckets(&host_lower);
        let mut best_rule: Option<&Arc<CompiledRule>> = None;
        let mut best_target: Option<Url> = None;
        let mut seen_group_ids: Option<HashSet<usize>> = None;

        for bucket in &buckets {
            if (bucket.local_redirect_mask & active_mask) == 0 {
                continue;
            }
            for group in &bucket.local_redirect_groups {
                if (group.local_redirect_mask & active_mask) == 0 {
                    continue;
                }
                if let Some(best) = best_rule {
                    if group.max_local_redirect_priority < best.rule.priority {
                        continue;
                    }
                }
                if buckets.len() > 1 {
                    let seen = seen_group_ids.get_or_insert_with(HashSet::new);
                    if !seen.insert(group.group_id) {
                        continue;
                    }
                }

                let mut group_matched: Option<bool> = None;
                for rule in &group.local_redirects {
                    if let Some(best) = best_rule {
                        if rule.rule.priority < best.rule.priority {
                            break;
                        }
                    }
                    let eff_mask = rule.effective_active_mask(active_mask, overrides);
                    if !is_effective(eff_mask, active_mask, exempt_mask, conflict_policy) {
                        continue;
                    }
                    let matched = *group_matched.get_or_insert_with(|| group.matches(url, url_str));
                    if !matched {
                        break;
                    }
                    let Some(target) = resolve_local_redirect(url, url_str, rule) else {
                        continue;
                    };
                    if best_rule.is_none_or(|best| rule.rule.priority > best.rule.priority) {
                        best_rule = Some(rule);
                        best_target = Some(target);
                    }
                    break;
                }
            }
        }

        if let (Some(rule), Some(target)) = (best_rule, best_target) {
            if let Some(list) = traces.as_mut() {
                list.push(IrAppliedRuleTrace {
                    stage: "redirect".to_string(),
                    rule_id: rule.rule.id.clone(),
                    source_mask: rule.rule.source_mask,
                    detail: target.as_str().to_string(),
                });
            }
            return Some(target);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn find_next_network_redirect(
        &self,
        url: &Url,
        url_str: &str,
        active_mask: u32,
        exempt_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        network_resolver: &dyn IrNetworkResolver,
        traces: &mut Option<Vec<IrAppliedRuleTrace>>,
    ) -> Option<Url> {
        let host_lower = url_host_lower(url);
        let buckets = self.collect_candidate_buckets(&host_lower);
        let mut seen_group_ids: Option<HashSet<usize>> = None;

        for bucket in &buckets {
            if (bucket.network_redirect_mask & active_mask) == 0 {
                continue;
            }
            for group in &bucket.network_redirect_groups {
                if (group.network_redirect_mask & active_mask) == 0 {
                    continue;
                }
                if buckets.len() > 1 {
                    let seen = seen_group_ids.get_or_insert_with(HashSet::new);
                    if !seen.insert(group.group_id) {
                        continue;
                    }
                }

                let mut group_matched: Option<bool> = None;
                for rule in &group.network_redirects {
                    let eff_mask = rule.effective_active_mask(active_mask, overrides);
                    if !is_effective(eff_mask, active_mask, exempt_mask, conflict_policy) {
                        continue;
                    }
                    let matched = *group_matched.get_or_insert_with(|| group.matches(url, url_str));
                    if !matched {
                        break;
                    }
                    let IrAction::UnwrapRedirect {
                        extractor,
                        allowed_schemes,
                        ..
                    } = &rule.rule.action
                    else {
                        continue;
                    };
                    let raw_target = match extractor {
                        IrRedirectExtractor::NetworkLocation => {
                            network_resolver.fetch_redirect_location(url)
                        }
                        IrRedirectExtractor::NetworkBodyRegex { .. } => {
                            let body = match network_resolver.fetch_body_text(url) {
                                Some(b) => b,
                                None => continue,
                            };
                            rule.extractor_regex()
                                .and_then(|re| re.capture_group(&body, 1))
                        }
                        _ => None,
                    };
                    let Some(raw_target) = raw_target else {
                        continue;
                    };
                    let Some(resolved) =
                        resolve_relative_or_absolute_target(url, &raw_target, allowed_schemes)
                    else {
                        continue;
                    };
                    if let Some(list) = traces.as_mut() {
                        list.push(IrAppliedRuleTrace {
                            stage: "network_redirect".to_string(),
                            rule_id: rule.rule.id.clone(),
                            source_mask: rule.rule.source_mask,
                            detail: resolved.as_str().to_string(),
                        });
                    }
                    return Some(resolved);
                }
            }
        }
        None
    }

    fn run_rewrites(
        &self,
        initial: Url,
        active_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        traces: &mut Option<Vec<IrAppliedRuleTrace>>,
    ) -> (Url, bool) {
        let mut current = initial;
        let mut current_str = current.as_str().to_string();
        let host_lower = url_host_lower(&current);
        let buckets = self.collect_candidate_buckets(&host_lower);
        let exempt_mask = self.compute_source_exempt_mask(&current, &current_str, active_mask);
        let mut seen_group_ids: Option<HashSet<usize>> = None;
        let mut any_rewrite = false;

        for bucket in &buckets {
            if (bucket.rewrite_mask & active_mask) == 0 {
                continue;
            }
            for group in &bucket.rewrite_groups {
                if (group.rewrite_mask & active_mask) == 0 {
                    continue;
                }
                if buckets.len() > 1 {
                    let seen = seen_group_ids.get_or_insert_with(HashSet::new);
                    if !seen.insert(group.group_id) {
                        continue;
                    }
                }

                let mut group_matched: Option<bool> = None;
                for rule in &group.rewrites {
                    let eff_mask = rule.effective_active_mask(active_mask, overrides);
                    if !is_effective(eff_mask, active_mask, exempt_mask, conflict_policy) {
                        continue;
                    }
                    let matched =
                        *group_matched.get_or_insert_with(|| group.matches(&current, &current_str));
                    if !matched {
                        break;
                    }

                    let updated = match &rule.rule.action {
                        IrAction::HostRewrite {
                            new_host,
                            path_prefix,
                        } => {
                            let mut next = current.clone();
                            if next.set_host(Some(new_host)).is_err() {
                                None
                            } else {
                                if let Some(prefix) = path_prefix.as_deref() {
                                    if !prefix.is_empty() {
                                        let cur_path = if current.path().is_empty() {
                                            "/"
                                        } else {
                                            current.path()
                                        };
                                        if !cur_path.starts_with(prefix) {
                                            next.set_path(&format!("{prefix}{cur_path}"));
                                        }
                                    }
                                }
                                Some(next)
                            }
                        }
                        IrAction::PathRewrite { replacement, .. } => {
                            let Some(re) = rule.action_regex() else {
                                continue;
                            };
                            let cur_path = current.path();
                            let new_path = re.replace_all(cur_path, replacement);
                            if new_path == cur_path {
                                None
                            } else {
                                let mut next = current.clone();
                                next.set_path(&new_path);
                                Some(next)
                            }
                        }
                        IrAction::RawRewrite { replacement, .. } => {
                            let Some(re) = rule.action_regex() else {
                                continue;
                            };
                            let candidate = re.replace_all(&current_str, replacement);
                            if candidate == current_str {
                                None
                            } else {
                                Url::parse(&candidate).ok()
                            }
                        }
                        _ => None,
                    };

                    if let Some(next_url) = updated {
                        if next_url.as_str() != current_str {
                            current_str = next_url.as_str().to_string();
                            current = next_url;
                            any_rewrite = true;
                            if let Some(list) = traces.as_mut() {
                                list.push(IrAppliedRuleTrace {
                                    stage: "rewrite".to_string(),
                                    rule_id: rule.rule.id.clone(),
                                    source_mask: rule.rule.source_mask,
                                    detail: current_str.clone(),
                                });
                            }
                        }
                    }
                }
            }
        }
        (current, any_rewrite)
    }

    fn run_param_and_fragment_rules(
        &self,
        mut url: Url,
        active_mask: u32,
        overrides: &RuleOverrides,
        conflict_policy: IrConflictPolicy,
        traces: &mut Option<Vec<IrAppliedRuleTrace>>,
    ) -> (Url, bool) {
        let has_query = url.query().is_some_and(|q| !q.is_empty());
        let has_fragment = url.fragment().is_some_and(|f| !f.is_empty());
        if !has_query && !has_fragment {
            return (url, false);
        }

        let url_str = url.as_str().to_string();
        let host_lower = url_host_lower(&url);
        let exempt_mask = self.compute_source_exempt_mask(&url, &url_str, active_mask);
        let buckets = self.collect_candidate_buckets(&host_lower);

        let mut matched_groups: Vec<&Arc<CompiledScopeGroup>> = Vec::with_capacity(4);
        let mut active_query_whitelists: Vec<&Arc<CompiledRule>> = Vec::new();
        let mut active_fragment_whitelists: Vec<&Arc<CompiledRule>> = Vec::new();
        let mut seen_group_ids: Option<HashSet<usize>> = None;

        for bucket in &buckets {
            let relevant_bucket_mask = (if has_query {
                bucket.query_param_mask
            } else {
                0
            }) | (if has_fragment {
                bucket.fragment_param_mask
            } else {
                0
            });
            if (relevant_bucket_mask & active_mask) == 0 {
                continue;
            }

            for group in &bucket.param_groups {
                let relevant_group_mask = (if has_query { group.query_param_mask } else { 0 })
                    | (if has_fragment {
                        group.fragment_param_mask
                    } else {
                        0
                    });
                if (relevant_group_mask & active_mask) == 0 {
                    continue;
                }

                if buckets.len() > 1 {
                    let seen = seen_group_ids.get_or_insert_with(HashSet::new);
                    if !seen.insert(group.group_id) {
                        continue;
                    }
                }

                if !group.matches(&url, &url_str) {
                    continue;
                }
                matched_groups.push(group);

                if has_query {
                    for wl in &group.query_whitelists {
                        let eff_mask = wl.effective_active_mask(active_mask, overrides);
                        if is_effective(eff_mask, active_mask, exempt_mask, conflict_policy) {
                            active_query_whitelists.push(wl);
                        }
                    }
                }
                if has_fragment {
                    for wl in &group.fragment_whitelists {
                        let eff_mask = wl.effective_active_mask(active_mask, overrides);
                        if is_effective(eff_mask, active_mask, exempt_mask, conflict_policy) {
                            active_fragment_whitelists.push(wl);
                        }
                    }
                }
            }
        }

        let mut query_changed = false;
        let mut new_query: Option<String> = None;
        if let Some(raw_query) = url.query() {
            if !raw_query.is_empty() {
                let pairs = split_raw_query_pairs(raw_query);
                let mut kept_raw: Vec<&str> = Vec::with_capacity(pairs.len());

                for pair in &pairs {
                    // 1. Whitelist retention rules
                    if let Some(wl) = active_query_whitelists
                        .iter()
                        .find(|wl| !wl.retains_key(&pair.decoded_key, &pair.decoded_key_lower))
                    {
                        query_changed = true;
                        if let Some(list) = traces.as_mut() {
                            list.push(IrAppliedRuleTrace {
                                stage: "whitelist".to_string(),
                                rule_id: wl.rule.id.clone(),
                                source_mask: wl.rule.source_mask,
                                detail: format!("dropped:{}", pair.decoded_key),
                            });
                        }
                        continue;
                    }

                    // 2. Global O(1) exact & prefix rules
                    let global_delete_mask = self.compute_global_param_delete_mask(
                        &pair.decoded_key_lower,
                        false,
                        active_mask,
                        overrides,
                    );
                    if is_effective(
                        global_delete_mask,
                        active_mask,
                        exempt_mask,
                        conflict_policy,
                    ) {
                        query_changed = true;
                        if let Some(list) = traces.as_mut() {
                            list.push(IrAppliedRuleTrace {
                                stage: "strip_global".to_string(),
                                rule_id: format!("global:{}", pair.decoded_key_lower),
                                source_mask: global_delete_mask,
                                detail: pair.decoded_key.clone(),
                            });
                        }
                        continue;
                    }

                    // 3. Matched scope-groups O(1) exact query strips
                    let scoped_exact_mask = compute_scoped_exact_delete_mask(
                        &matched_groups,
                        &pair.decoded_key_lower,
                        false,
                        active_mask,
                        overrides,
                    );
                    if is_effective(scoped_exact_mask, active_mask, exempt_mask, conflict_policy) {
                        query_changed = true;
                        if let Some(list) = traces.as_mut() {
                            list.push(IrAppliedRuleTrace {
                                stage: "strip_scoped_exact".to_string(),
                                rule_id: format!("scoped:{}", pair.decoded_key_lower),
                                source_mask: scoped_exact_mask,
                                detail: pair.decoded_key.clone(),
                            });
                        }
                        continue;
                    }

                    // 4. Matched scope-groups dynamic (regex / prefix / value-conditional) strips
                    if let Some(strip_rule) = find_dynamic_strip_rule(
                        &matched_groups,
                        &pair.decoded_key,
                        &pair.decoded_key_lower,
                        &pair.decoded_value,
                        false,
                        active_mask,
                        exempt_mask,
                        overrides,
                        conflict_policy,
                    ) {
                        query_changed = true;
                        if let Some(list) = traces.as_mut() {
                            list.push(IrAppliedRuleTrace {
                                stage: "strip_scoped".to_string(),
                                rule_id: strip_rule.rule.id.clone(),
                                source_mask: strip_rule.rule.source_mask,
                                detail: if pair.decoded_value.is_empty() {
                                    pair.decoded_key.clone()
                                } else {
                                    format!("{}={}", pair.decoded_key, pair.decoded_value)
                                },
                            });
                        }
                        continue;
                    }

                    kept_raw.push(pair.raw);
                }

                if query_changed {
                    new_query = if kept_raw.is_empty() {
                        None
                    } else {
                        Some(kept_raw.join("&"))
                    };
                }
            }
        }

        let mut fragment_changed = false;
        let mut new_fragment: Option<String> = None;
        if let Some(raw_frag) = url.fragment() {
            if !raw_frag.is_empty() {
                let parts: Vec<&str> = raw_frag.split('&').collect();
                let mut kept_parts: Vec<&str> = Vec::with_capacity(parts.len());

                for part in parts {
                    let (key, value) = match part.find('=') {
                        Some(eq) => (&part[..eq], &part[eq + 1..]),
                        None => (part, ""),
                    };
                    let key_lower = key.to_lowercase();

                    if active_fragment_whitelists
                        .iter()
                        .any(|wl| !wl.retains_key(key, &key_lower))
                    {
                        fragment_changed = true;
                        continue;
                    }

                    let global_delete_mask = self.compute_global_param_delete_mask(
                        &key_lower,
                        true,
                        active_mask,
                        overrides,
                    );
                    if is_effective(
                        global_delete_mask,
                        active_mask,
                        exempt_mask,
                        conflict_policy,
                    ) {
                        fragment_changed = true;
                        continue;
                    }

                    let scoped_exact_mask = compute_scoped_exact_delete_mask(
                        &matched_groups,
                        &key_lower,
                        true,
                        active_mask,
                        overrides,
                    );
                    if is_effective(scoped_exact_mask, active_mask, exempt_mask, conflict_policy) {
                        fragment_changed = true;
                        continue;
                    }

                    if find_dynamic_strip_rule(
                        &matched_groups,
                        key,
                        &key_lower,
                        value,
                        true,
                        active_mask,
                        exempt_mask,
                        overrides,
                        conflict_policy,
                    )
                    .is_some()
                    {
                        fragment_changed = true;
                        continue;
                    }

                    kept_parts.push(part);
                }

                if fragment_changed {
                    new_fragment = if kept_parts.is_empty() {
                        None
                    } else {
                        Some(kept_parts.join("&"))
                    };
                }
            }
        }

        if !query_changed && !fragment_changed {
            return (url, false);
        }

        if query_changed {
            url.set_query(new_query.as_deref());
        }
        if fragment_changed {
            url.set_fragment(new_fragment.as_deref());
        }
        (url, true)
    }

    fn compute_global_param_delete_mask(
        &self,
        key_lower: &str,
        is_fragment: bool,
        active_mask: u32,
        overrides: &RuleOverrides,
    ) -> u32 {
        let mut delete_mask = 0u32;
        let exact_map = if is_fragment {
            &self.global_exact_fragment
        } else {
            &self.global_exact_query
        };
        if let Some(rules) = exact_map.get(key_lower) {
            for rule in rules {
                delete_mask |= rule.effective_active_mask(active_mask, overrides);
            }
        }
        for prefix_rule in &self.global_prefix_rules {
            if let IrAction::StripParam {
                matcher: IrParamMatcher::Prefix { value },
                target,
                ..
            } = &prefix_rule.rule.action
            {
                let matches_target = if is_fragment {
                    target.includes_fragment()
                } else {
                    target.includes_query()
                };
                if matches_target && key_lower.starts_with(value.as_str()) {
                    delete_mask |= prefix_rule.effective_active_mask(active_mask, overrides);
                }
            }
        }
        delete_mask
    }

    fn compute_source_exempt_mask(&self, url: &Url, url_str: &str, active_mask: u32) -> u32 {
        let mut exempt_mask = 0u32;
        let host = url_host_lower(url);

        if let Some(list) = self.exemption_exact_buckets.get(&host) {
            for ex in list {
                if (ex.exemption.source_mask & active_mask) != 0 && ex.matches(url, url_str) {
                    exempt_mask |= ex.exemption.source_mask;
                }
            }
        }
        for_each_host_suffix(&host, |suffix| {
            if let Some(list) = self.exemption_suffix_buckets.get(suffix) {
                for ex in list {
                    if (ex.exemption.source_mask & active_mask) != 0 && ex.matches(url, url_str) {
                        exempt_mask |= ex.exemption.source_mask;
                    }
                }
            }
        });
        for ex in &self.exemption_fallback {
            if (ex.exemption.source_mask & active_mask) != 0 && ex.matches(url, url_str) {
                exempt_mask |= ex.exemption.source_mask;
            }
        }
        exempt_mask
    }

    fn collect_candidate_buckets(&self, host_lower: &str) -> Vec<&RuntimeBucket> {
        let mut result: Vec<&RuntimeBucket> = Vec::with_capacity(6);
        if let Some(b) = self.host_exact_buckets.get(host_lower) {
            result.push(b);
        }
        for_each_host_suffix(host_lower, |suffix| {
            if let Some(b) = self.host_suffix_buckets.get(suffix) {
                result.push(b);
            }
        });
        if !self.host_stem_buckets.is_empty() {
            for_each_host_label(host_lower, |label| {
                if let Some(b) = self.host_stem_buckets.get(label) {
                    if !result.iter().any(|existing| std::ptr::eq(*existing, b)) {
                        result.push(b);
                    }
                }
            });
        }
        if !self.global_bucket.is_empty() {
            result.push(&self.global_bucket);
        }
        if !self.fallback_bucket.is_empty() {
            result.push(&self.fallback_bucket);
        }
        result
    }
}

fn compute_scoped_exact_delete_mask(
    matched_groups: &[&Arc<CompiledScopeGroup>],
    key_lower: &str,
    is_fragment: bool,
    active_mask: u32,
    overrides: &RuleOverrides,
) -> u32 {
    let mut delete_mask = 0u32;
    for group in matched_groups {
        let map = if is_fragment {
            &group.exact_fragment_strips
        } else {
            &group.exact_query_strips
        };
        if let Some(rules) = map.get(key_lower) {
            for rule in rules {
                delete_mask |= rule.effective_active_mask(active_mask, overrides);
            }
        }
    }
    delete_mask
}

#[allow(clippy::too_many_arguments)]
fn find_dynamic_strip_rule<'a>(
    matched_groups: &[&'a Arc<CompiledScopeGroup>],
    key: &str,
    key_lower: &str,
    value: &str,
    is_fragment: bool,
    active_mask: u32,
    exempt_mask: u32,
    overrides: &RuleOverrides,
    conflict_policy: IrConflictPolicy,
) -> Option<&'a Arc<CompiledRule>> {
    for group in matched_groups {
        let rules = if is_fragment {
            &group.dynamic_fragment_strips
        } else {
            &group.dynamic_query_strips
        };
        for rule in rules {
            let eff_mask = rule.effective_active_mask(active_mask, overrides);
            if !is_effective(eff_mask, active_mask, exempt_mask, conflict_policy) {
                continue;
            }
            if rule.matches_param_key_and_value(key, key_lower, value) {
                return Some(rule);
            }
        }
    }
    None
}

fn is_effective(
    delete_mask: u32,
    active_mask: u32,
    exempt_mask: u32,
    policy: IrConflictPolicy,
) -> bool {
    let active_delete = delete_mask & active_mask;
    if active_delete == 0 {
        return false;
    }
    match policy {
        IrConflictPolicy::PerSourceExact => (active_delete & !exempt_mask) != 0,
        IrConflictPolicy::ExemptionWins => (exempt_mask & active_mask) == 0,
    }
}

fn resolve_local_redirect(url: &Url, url_str: &str, rule: &CompiledRule) -> Option<Url> {
    let IrAction::UnwrapRedirect {
        extractor,
        allowed_schemes,
        preserve_outer_query,
    } = &rule.rule.action
    else {
        return None;
    };

    match extractor {
        IrRedirectExtractor::QueryParam { param, base64_url } => {
            let raw = find_query_param_ignore_case(url, param)?;
            if raw.trim().is_empty() {
                return None;
            }
            let target = if *base64_url {
                decode_base64_url(&raw)?
            } else {
                raw
            };
            build_validated_target_url(&target, allowed_schemes, "https")
        }
        IrRedirectExtractor::PathRegex {
            prepend_scheme,
            template,
            ..
        } => {
            let re = rule.extractor_regex()?;
            let captures = re.capture_groups_1_to_n(url.path())?;
            if captures.is_empty() {
                return None;
            }
            let raw = match template {
                None => {
                    let scheme = prepend_scheme.trim();
                    let scheme = if scheme.is_empty() { "https" } else { scheme };
                    format!("{scheme}://{}", captures.join("/"))
                }
                Some(tmpl) => expand_template(tmpl, &captures),
            };
            let with_query = match (preserve_outer_query, url.query()) {
                (true, Some(q)) if !q.is_empty() && !raw.contains('?') => format!("{raw}?{q}"),
                _ => raw,
            };
            build_validated_target_url(&with_query, allowed_schemes, "https")
        }
        IrRedirectExtractor::UrlRegexCapture {
            recursive_percent_decode: do_decode,
            ..
        } => {
            let re = rule.extractor_regex()?;
            let captured = re.capture_group(url_str, 1)?;
            if captured.trim().is_empty() {
                return None;
            }
            let decoded = if *do_decode {
                recursive_percent_decode(&captured)
            } else {
                captured
            };
            build_validated_target_url(&decoded, allowed_schemes, "http")
        }
        IrRedirectExtractor::NetworkLocation | IrRedirectExtractor::NetworkBodyRegex { .. } => None,
    }
}

fn expand_template(template: &str, captures: &[String]) -> String {
    static PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();
    let re =
        PLACEHOLDER_RE.get_or_init(|| Regex::new(r"\$(\d+)").expect("valid placeholder regex"));
    re.replace_all(template, |caps: &regex::Captures<'_>| {
        let idx = caps
            .get(1)
            .and_then(|m| m.as_str().parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1));
        match idx.and_then(|i| captures.get(i)) {
            Some(val) => val.clone(),
            None => caps[0].to_string(),
        }
    })
    .into_owned()
}

fn is_scheme_allowed(scheme: &str, allowed_schemes: &BTreeSet<String>) -> bool {
    if allowed_schemes.is_empty() {
        scheme == "http" || scheme == "https"
    } else {
        allowed_schemes.contains(scheme)
    }
}

fn resolve_relative_or_absolute_target(
    current: &Url,
    raw_location: &str,
    allowed_schemes: &BTreeSet<String>,
) -> Option<Url> {
    let trimmed = raw_location.trim();
    let resolved = resolve_redirect(current, trimmed)?;
    let scheme = resolved.scheme().to_ascii_lowercase();
    if !is_scheme_allowed(&scheme, allowed_schemes) {
        return None;
    }
    if scheme == "http" || scheme == "https" {
        let host = url_host_lower(&resolved);
        if host.is_empty() {
            return None;
        }
        if host == "localhost" && !trimmed.to_ascii_lowercase().contains("localhost") {
            return None;
        }
    }
    Some(resolved)
}

fn build_validated_target_url(
    raw: &str,
    allowed_schemes: &BTreeSet<String>,
    default_scheme: &str,
) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F)
    {
        return None;
    }
    let with_scheme = if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else if has_url_scheme(trimmed) {
        trimmed.to_string()
    } else {
        format!("{default_scheme}://{trimmed}")
    };
    let parsed = Url::parse(&with_scheme).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !is_scheme_allowed(&scheme, allowed_schemes) {
        return None;
    }
    if scheme == "http" || scheme == "https" {
        let host = url_host_lower(&parsed);
        if host.is_empty() {
            return None;
        }
        if host == "localhost" && !trimmed.to_ascii_lowercase().contains("localhost") {
            return None;
        }
    }
    Some(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ScopeKey {
    scope: IrUrlMatcher,
    excludes: Vec<IrUrlMatcher>,
}

struct CompiledScopeGroup {
    group_id: usize,
    scope: IrUrlMatcher,
    excludes: Vec<IrUrlMatcher>,
    compiled_scope: CompiledUrlMatcher,
    compiled_excludes: OnceLock<Vec<CompiledUrlMatcher>>,

    local_redirects: Vec<Arc<CompiledRule>>,
    network_redirects: Vec<Arc<CompiledRule>>,
    rewrites: Vec<Arc<CompiledRule>>,
    query_whitelists: Vec<Arc<CompiledRule>>,
    fragment_whitelists: Vec<Arc<CompiledRule>>,
    exact_query_strips: HashMap<String, Vec<Arc<CompiledRule>>>,
    exact_fragment_strips: HashMap<String, Vec<Arc<CompiledRule>>>,
    dynamic_query_strips: Vec<Arc<CompiledRule>>,
    dynamic_fragment_strips: Vec<Arc<CompiledRule>>,

    local_redirect_mask: u32,
    network_redirect_mask: u32,
    rewrite_mask: u32,
    query_param_mask: u32,
    fragment_param_mask: u32,
    max_local_redirect_priority: i32,
}

impl CompiledScopeGroup {
    fn new(group_id: usize, scope: IrUrlMatcher, excludes: Vec<IrUrlMatcher>) -> Self {
        let compiled_scope = CompiledUrlMatcher::new(scope.clone());
        Self {
            group_id,
            scope,
            excludes,
            compiled_scope,
            compiled_excludes: OnceLock::new(),
            local_redirects: Vec::new(),
            network_redirects: Vec::new(),
            rewrites: Vec::new(),
            query_whitelists: Vec::new(),
            fragment_whitelists: Vec::new(),
            exact_query_strips: HashMap::new(),
            exact_fragment_strips: HashMap::new(),
            dynamic_query_strips: Vec::new(),
            dynamic_fragment_strips: Vec::new(),
            local_redirect_mask: 0,
            network_redirect_mask: 0,
            rewrite_mask: 0,
            query_param_mask: 0,
            fragment_param_mask: 0,
            max_local_redirect_priority: i32::MIN,
        }
    }

    fn has_params(&self) -> bool {
        self.query_param_mask != 0 || self.fragment_param_mask != 0
    }

    fn add(&mut self, rule: Arc<CompiledRule>) {
        let mask = rule.rule.source_mask;
        match &rule.rule.action {
            IrAction::UnwrapRedirect { extractor, .. } => match extractor {
                IrRedirectExtractor::NetworkLocation
                | IrRedirectExtractor::NetworkBodyRegex { .. } => {
                    self.network_redirect_mask |= mask;
                    self.network_redirects.push(rule);
                }
                _ => {
                    self.local_redirect_mask |= mask;
                    if rule.rule.priority > self.max_local_redirect_priority {
                        self.max_local_redirect_priority = rule.rule.priority;
                    }
                    self.local_redirects.push(rule);
                }
            },
            IrAction::HostRewrite { .. }
            | IrAction::PathRewrite { .. }
            | IrAction::RawRewrite { .. } => {
                self.rewrite_mask |= mask;
                self.rewrites.push(rule);
            }
            IrAction::RetainParams { target, .. } => {
                if target.includes_query() {
                    self.query_param_mask |= mask;
                    self.query_whitelists.push(Arc::clone(&rule));
                }
                if target.includes_fragment() {
                    self.fragment_param_mask |= mask;
                    self.fragment_whitelists.push(rule);
                }
            }
            IrAction::StripParam {
                matcher,
                value_pattern,
                target,
            } => {
                let exact_name = match (matcher, value_pattern) {
                    (IrParamMatcher::Exact { name }, None) => Some(name.clone()),
                    _ => None,
                };
                if target.includes_query() {
                    self.query_param_mask |= mask;
                    if let Some(name) = &exact_name {
                        self.exact_query_strips
                            .entry(name.clone())
                            .or_default()
                            .push(Arc::clone(&rule));
                    } else {
                        self.dynamic_query_strips.push(Arc::clone(&rule));
                    }
                }
                if target.includes_fragment() {
                    self.fragment_param_mask |= mask;
                    if let Some(name) = exact_name {
                        self.exact_fragment_strips
                            .entry(name)
                            .or_default()
                            .push(rule);
                    } else {
                        self.dynamic_fragment_strips.push(rule);
                    }
                }
            }
        }
    }

    fn finalize_order(&mut self) {
        if self.local_redirects.len() > 1 {
            self.local_redirects.sort_by(|a, b| {
                b.rule
                    .priority
                    .cmp(&a.rule.priority)
                    .then_with(|| a.rule.id.cmp(&b.rule.id))
            });
        }
        if self.network_redirects.len() > 1 {
            self.network_redirects.sort_by(|a, b| {
                b.rule
                    .priority
                    .cmp(&a.rule.priority)
                    .then_with(|| a.rule.id.cmp(&b.rule.id))
            });
        }
    }

    fn matches(&self, url: &Url, url_str: &str) -> bool {
        if !self.compiled_scope.matches(url, url_str) {
            return false;
        }
        if self.excludes.is_empty() {
            return true;
        }
        let excludes = self.compiled_excludes.get_or_init(|| {
            self.excludes
                .iter()
                .cloned()
                .map(CompiledUrlMatcher::new)
                .collect()
        });
        !excludes.iter().any(|ex| ex.matches(url, url_str))
    }
}

#[derive(Default)]
struct RuntimeBucket {
    local_redirect_groups: Vec<Arc<CompiledScopeGroup>>,
    network_redirect_groups: Vec<Arc<CompiledScopeGroup>>,
    rewrite_groups: Vec<Arc<CompiledScopeGroup>>,
    param_groups: Vec<Arc<CompiledScopeGroup>>,

    local_redirect_mask: u32,
    network_redirect_mask: u32,
    rewrite_mask: u32,
    query_param_mask: u32,
    fragment_param_mask: u32,
}

impl RuntimeBucket {
    fn is_empty(&self) -> bool {
        self.local_redirect_groups.is_empty()
            && self.network_redirect_groups.is_empty()
            && self.rewrite_groups.is_empty()
            && self.param_groups.is_empty()
    }

    fn add_group(&mut self, group: Arc<CompiledScopeGroup>) {
        if !group.local_redirects.is_empty() {
            self.local_redirect_mask |= group.local_redirect_mask;
            self.local_redirect_groups.push(Arc::clone(&group));
        }
        if !group.network_redirects.is_empty() {
            self.network_redirect_mask |= group.network_redirect_mask;
            self.network_redirect_groups.push(Arc::clone(&group));
        }
        if !group.rewrites.is_empty() {
            self.rewrite_mask |= group.rewrite_mask;
            self.rewrite_groups.push(Arc::clone(&group));
        }
        if group.has_params() {
            self.query_param_mask |= group.query_param_mask;
            self.fragment_param_mask |= group.fragment_param_mask;
            self.param_groups.push(group);
        }
    }
}

struct CompiledExemption {
    exemption: IrSourceExemption,
    compiled_scope: CompiledUrlMatcher,
}

impl CompiledExemption {
    fn new(exemption: IrSourceExemption) -> Self {
        let compiled_scope = CompiledUrlMatcher::new(exemption.scope.clone());
        Self {
            exemption,
            compiled_scope,
        }
    }

    fn matches(&self, url: &Url, url_str: &str) -> bool {
        self.compiled_scope.matches(url, url_str)
    }
}

struct CompiledRule {
    rule: IrRule,
    provenance_entries: Vec<(u32, Option<String>, bool)>,
    extractor_regex: OnceLock<Option<CompiledRegex>>,
    action_regex: OnceLock<Option<CompiledRegex>>,
    value_regex: OnceLock<Option<CompiledRegex>>,
}

impl CompiledRule {
    fn new(rule: IrRule) -> Self {
        let provenance_entries = rule
            .provenances
            .iter()
            .map(|prov| {
                let src_id = IrSource::from_bit(prov.source_bit)
                    .map(|s| s.id())
                    .unwrap_or("");
                let full_key = prov.group_key.as_ref().map(|g| format!("{src_id}:{g}"));
                (prov.source_mask(), full_key, prov.default_enabled)
            })
            .collect();
        Self {
            rule,
            provenance_entries,
            extractor_regex: OnceLock::new(),
            action_regex: OnceLock::new(),
            value_regex: OnceLock::new(),
        }
    }

    fn extractor_regex(&self) -> Option<&CompiledRegex> {
        self.extractor_regex
            .get_or_init(|| {
                let IrAction::UnwrapRedirect { extractor, .. } = &self.rule.action else {
                    return None;
                };
                match extractor {
                    IrRedirectExtractor::PathRegex { pattern, .. } => {
                        CompiledRegex::compile_substring(pattern, false)
                    }
                    IrRedirectExtractor::UrlRegexCapture { pattern, .. } => {
                        CompiledRegex::compile_substring(pattern, true)
                    }
                    IrRedirectExtractor::NetworkBodyRegex { pattern } => {
                        CompiledRegex::compile_substring(pattern, false)
                    }
                    _ => None,
                }
            })
            .as_ref()
    }

    fn action_regex(&self) -> Option<&CompiledRegex> {
        self.action_regex
            .get_or_init(|| match &self.rule.action {
                IrAction::RawRewrite {
                    pattern,
                    case_insensitive,
                    ..
                } => CompiledRegex::compile_substring(pattern, *case_insensitive),
                IrAction::PathRewrite {
                    pattern,
                    case_insensitive,
                    ..
                } => CompiledRegex::compile_substring(pattern, *case_insensitive),
                IrAction::RetainParams {
                    retain_key_regex: Some(pat),
                    ..
                } => CompiledRegex::compile_full_match(pat, true),
                IrAction::StripParam {
                    matcher:
                        IrParamMatcher::RegexParam {
                            pattern,
                            case_insensitive,
                        },
                    ..
                } => CompiledRegex::compile_full_match(pattern, *case_insensitive),
                _ => None,
            })
            .as_ref()
    }

    fn value_regex(&self) -> Option<&CompiledRegex> {
        self.value_regex
            .get_or_init(|| match &self.rule.action {
                IrAction::StripParam {
                    value_pattern: Some(pat),
                    ..
                } => CompiledRegex::compile_full_match(pat, true),
                _ => None,
            })
            .as_ref()
    }

    fn effective_active_mask(&self, active_mask: u32, overrides: &RuleOverrides) -> u32 {
        if (self.rule.source_mask & active_mask) == 0 {
            return 0;
        }
        let mut mask = 0u32;
        for (src_mask, full_group_key, default_enabled) in &self.provenance_entries {
            if (*src_mask & active_mask) == 0 {
                continue;
            }
            if let Some(full_key) = full_group_key {
                let enabled = if *default_enabled {
                    !overrides.disabled_groups.contains(full_key)
                } else {
                    overrides.enabled_default_off_groups.contains(full_key)
                };
                if !enabled {
                    continue;
                }
            }
            mask |= *src_mask;
        }
        mask
    }

    fn retains_key(&self, key: &str, key_lower: &str) -> bool {
        let IrAction::RetainParams {
            retain_exact_keys,
            retain_key_regex,
            ..
        } = &self.rule.action
        else {
            return true;
        };
        if retain_exact_keys.is_empty() && retain_key_regex.is_none() {
            return false;
        }
        if retain_exact_keys.contains(key_lower) {
            return true;
        }
        self.action_regex().is_some_and(|re| re.is_match(key))
    }

    fn matches_param_key_and_value(&self, key: &str, key_lower: &str, value: &str) -> bool {
        let IrAction::StripParam { matcher, .. } = &self.rule.action else {
            return false;
        };
        let key_matched = match matcher {
            IrParamMatcher::Exact { name } => key_lower == name,
            IrParamMatcher::Prefix { value: pref } => key_lower.starts_with(pref.as_str()),
            IrParamMatcher::RegexParam { .. } => {
                self.action_regex().is_some_and(|re| re.is_match(key))
            }
        };
        if !key_matched {
            return false;
        }
        match self.value_regex() {
            None => true,
            Some(re) => re.is_match(value),
        }
    }
}

struct CompiledUrlMatcher {
    matcher: IrUrlMatcher,
    host_regex: OnceLock<Option<CompiledRegex>>,
    path_query_glob_regex: OnceLock<Option<CompiledRegex>>,
    path_regex: OnceLock<Option<CompiledRegex>>,
    query_regex: OnceLock<Option<CompiledRegex>>,
    fragment_regex: OnceLock<Option<CompiledRegex>>,
    full_regex: OnceLock<Option<CompiledRegex>>,
}

impl CompiledUrlMatcher {
    fn new(matcher: IrUrlMatcher) -> Self {
        Self {
            matcher,
            host_regex: OnceLock::new(),
            path_query_glob_regex: OnceLock::new(),
            path_regex: OnceLock::new(),
            query_regex: OnceLock::new(),
            fragment_regex: OnceLock::new(),
            full_regex: OnceLock::new(),
        }
    }

    fn matches(&self, url: &Url, url_str: &str) -> bool {
        match &self.matcher {
            IrUrlMatcher::AnyUrl => true,
            IrUrlMatcher::FullRegex {
                pattern,
                case_insensitive,
            } => self
                .full_regex
                .get_or_init(|| CompiledRegex::compile_substring(pattern, *case_insensitive))
                .as_ref()
                .is_some_and(|re| re.is_match(url_str)),
            IrUrlMatcher::Structured {
                schemes,
                host,
                path_query_glob,
                path_regex,
                query_regex,
                fragment_regex,
            } => {
                if !schemes.is_empty() {
                    let proto = url.scheme().to_ascii_lowercase();
                    if !schemes.iter().any(|s| s == &proto) {
                        return false;
                    }
                }
                let host_lower = url_host_lower(url);
                let host_ok = match host {
                    IrHostMatcher::AnyHost => !host_lower.is_empty(),
                    IrHostMatcher::Exact { host } => host_lower == *host,
                    IrHostMatcher::Suffix { suffix } => {
                        host_lower == *suffix
                            || (host_lower.len() > suffix.len()
                                && host_lower.ends_with(suffix.as_str())
                                && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1]
                                    == b'.')
                    }
                    IrHostMatcher::Glob { pattern } => {
                        !host_lower.is_empty()
                            && self
                                .host_regex
                                .get_or_init(|| compile_host_glob(pattern))
                                .as_ref()
                                .is_some_and(|re| re.is_match(&host_lower))
                    }
                    IrHostMatcher::RegexHost { pattern } => {
                        !host_lower.is_empty()
                            && self
                                .host_regex
                                .get_or_init(|| CompiledRegex::compile_full_match(pattern, true))
                                .as_ref()
                                .is_some_and(|re| re.is_match(&host_lower))
                    }
                };
                if !host_ok {
                    return false;
                }

                if let Some(glob) = path_query_glob {
                    let normalized_path = if url.path().is_empty() {
                        "/"
                    } else {
                        url.path()
                    };
                    let path_with_query = match url.query() {
                        Some(q) if !q.is_empty() => format!("{normalized_path}?{q}"),
                        _ => normalized_path.to_string(),
                    };
                    let matched = self
                        .path_query_glob_regex
                        .get_or_init(|| compile_glob_regex(glob))
                        .as_ref()
                        .is_some_and(|re| re.is_match(&path_with_query));
                    if !matched {
                        return false;
                    }
                }

                if let Some(pat) = path_regex {
                    let normalized_path = if url.path().is_empty() {
                        "/"
                    } else {
                        url.path()
                    };
                    let re = self
                        .path_regex
                        .get_or_init(|| CompiledRegex::compile_full_match(pat, true))
                        .as_ref();
                    let matched =
                        re.is_some_and(|r| r.is_match(normalized_path) || r.is_match(url.path()));
                    if !matched {
                        return false;
                    }
                }

                if let Some(pat) = query_regex {
                    let Some(q) = url.query().filter(|q| !q.is_empty()) else {
                        return false;
                    };
                    let matched = self
                        .query_regex
                        .get_or_init(|| CompiledRegex::compile_full_match(pat, true))
                        .as_ref()
                        .is_some_and(|re| re.is_match(q));
                    if !matched {
                        return false;
                    }
                }

                if let Some(pat) = fragment_regex {
                    let Some(f) = url.fragment().filter(|f| !f.is_empty()) else {
                        return false;
                    };
                    let matched = self
                        .fragment_regex
                        .get_or_init(|| CompiledRegex::compile_full_match(pat, true))
                        .as_ref()
                        .is_some_and(|re| re.is_match(f));
                    if !matched {
                        return false;
                    }
                }

                true
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum IndexKey {
    Global,
    Exact(String),
    Suffix(String),
    Stem(String),
}

fn safe_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9-]{2,}$").expect("valid safe label regex"))
}

fn clearurls_host_stem_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\^https?\??:(?:\\/|/){2}(?:\(\?:[^)|]*\\\.(?:\|[^)|]*\\\.)*\)[*+?]*)*(?:www\\\.)?([a-z0-9-]{2,})(?:\\\.|\(\?:\\\.)",
        )
        .expect("valid clearurls stem regex")
    })
}

fn exact_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[a-z0-9-]+(?:\\\.[a-z0-9-]+)+$").expect("valid exact host regex")
    })
}

fn suffix_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:\.\+\\\.|\(\?:\.\+\\\.\)\?|\(\.\+\\\.\)\?|\([a-z0-9|]+\\\.\)\?|\([a-z0-9|]+\)\\\.|\(\([a-z0-9|]+\)\\\.\)\?)([a-z0-9-]+(?:\\\.[a-z0-9-]+)+)$",
        )
        .expect("valid suffix host regex")
    })
}

fn stem_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:\.\+\\\.|\(\.\+\\\.\)\?|\([a-z0-9|]+\\\.\)\?|\([a-z0-9|]+\)\\\.)?([a-z0-9-]{2,})\\\.(.+)$",
        )
        .expect("valid stem host regex")
    })
}

/// Conservative static host index extractor. Never returns a narrower key than the matcher
/// actually accepts; when uncertain, returns empty Vec so the rule lands in the fallback bucket.
fn extract_index_keys(scope: &IrUrlMatcher) -> Vec<IndexKey> {
    match scope {
        IrUrlMatcher::AnyUrl => vec![IndexKey::Global],
        IrUrlMatcher::Structured { host, .. } => match host {
            IrHostMatcher::AnyHost => vec![IndexKey::Global],
            IrHostMatcher::Exact { host } => vec![IndexKey::Exact(host.clone())],
            IrHostMatcher::Suffix { suffix } => vec![IndexKey::Suffix(suffix.clone())],
            IrHostMatcher::Glob { pattern } => {
                let stem = pattern
                    .split('.')
                    .map(|p| p.to_ascii_lowercase())
                    .find(|p| {
                        !p.is_empty()
                            && !p.contains('*')
                            && p != "www"
                            && p != "m"
                            && safe_label_re().is_match(p)
                    });
                match stem {
                    Some(s) => vec![IndexKey::Stem(s)],
                    None => Vec::new(),
                }
            }
            IrHostMatcher::RegexHost { pattern } => extract_regex_host_index_keys(pattern),
        },
        IrUrlMatcher::FullRegex { pattern, .. } => {
            if !pattern.starts_with('^') || has_top_level_alternation(pattern) {
                return Vec::new();
            }
            let stem = clearurls_host_stem_re()
                .captures(pattern)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_ascii_lowercase());
            match stem {
                Some(s) if s != "www" && s != "com" => vec![IndexKey::Stem(s)],
                _ => Vec::new(),
            }
        }
    }
}

fn extract_regex_host_index_keys(pattern: &str) -> Vec<IndexKey> {
    let branches = split_top_level_alternation(pattern);
    if branches.is_empty() {
        return Vec::new();
    }
    let mut keys = Vec::with_capacity(branches.len());
    for branch in branches {
        let cleaned = branch.trim_start_matches('^').trim_end_matches('$');
        if exact_host_re().is_match(cleaned) {
            keys.push(IndexKey::Exact(cleaned.replace(r"\.", ".").to_lowercase()));
            continue;
        }
        if let Some(caps) = suffix_host_re().captures(cleaned) {
            if let Some(m) = caps.get(1) {
                keys.push(IndexKey::Suffix(
                    m.as_str().replace(r"\.", ".").to_lowercase(),
                ));
                continue;
            }
        }
        if let Some(caps) = stem_host_re().captures(cleaned) {
            if let Some(m) = caps.get(1) {
                let stem = m.as_str().to_lowercase();
                if stem != "www" && stem != "m" && safe_label_re().is_match(&stem) {
                    keys.push(IndexKey::Stem(stem));
                    continue;
                }
            }
        }
        return Vec::new();
    }
    let mut unique = Vec::with_capacity(keys.len());
    for k in keys {
        if !unique.contains(&k) {
            unique.push(k);
        }
    }
    unique
}

fn has_top_level_alternation(pattern: &str) -> bool {
    let mut depth = 0usize;
    let mut in_class = false;
    let mut escaped = false;
    for c in pattern.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '[' => in_class = true,
            ']' => in_class = false,
            '(' if !in_class => depth += 1,
            ')' if !in_class => depth = depth.saturating_sub(1),
            '|' if !in_class && depth == 0 => return true,
            _ => {}
        }
    }
    false
}

fn split_top_level_alternation(pattern: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut escaped = false;
    for c in pattern.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' => {
                current.push(c);
                escaped = true;
            }
            '[' => {
                in_class = true;
                current.push(c);
            }
            ']' => {
                in_class = false;
                current.push(c);
            }
            '(' => {
                if !in_class {
                    depth += 1;
                }
                current.push(c);
            }
            ')' => {
                if !in_class {
                    depth = depth.saturating_sub(1);
                }
                current.push(c);
            }
            '|' if !in_class && depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    parts.push(current);
    parts
}

fn url_host_lower(url: &Url) -> String {
    url.host_str()
        .map(|h| h.to_ascii_lowercase())
        .unwrap_or_default()
}

fn for_each_host_suffix(host: &str, mut action: impl FnMut(&str)) {
    if host.is_empty() {
        return;
    }
    action(host);
    let mut rest = host;
    while let Some(dot) = rest.find('.') {
        if dot + 1 >= rest.len() {
            break;
        }
        rest = &rest[dot + 1..];
        action(rest);
    }
}

fn for_each_host_label(host: &str, mut action: impl FnMut(&str)) {
    for label in host.split('.') {
        if !label.is_empty() {
            action(label);
        }
    }
}

fn compile_host_glob(host_pattern: &str) -> Option<CompiledRegex> {
    let (has_leading_sub, body) = match host_pattern.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, host_pattern),
    };
    let mut pat = String::new();
    if has_leading_sub {
        pat.push_str(r"(?:.+\.)?");
    }
    for c in body.chars() {
        if c == '*' {
            pat.push_str(".*");
        } else {
            pat.push_str(&regex::escape(&c.to_string()));
        }
    }
    CompiledRegex::compile_full_match(&pat, true)
}

fn compile_glob_regex(pattern: &str) -> Option<CompiledRegex> {
    let mut pat = String::new();
    for c in pattern.chars() {
        if c == '*' {
            pat.push_str(".*");
        } else {
            pat.push_str(&regex::escape(&c.to_string()));
        }
    }
    CompiledRegex::compile_full_match(&pat, false)
}
