//! Upstream rule format derived from `zhanghai/Untracker` (`BuiltinRuleList.kt`),
//! Copyright 2023 Google LLC, licensed under the Apache License, Version 2.0.
//!
//! Compiles `BuiltinRuleList.kt` directly into a declarative `IrModule` on-device
//! with zero JavaScript runtime dependency.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use limi_ir_core::{
    is_valid_regex, IrAction, IrCompileDiagnostic, IrHostMatcher, IrModule, IrParamMatcher,
    IrParamTarget, IrRedirectExtractor, IrRule, IrRuleGroupInfo, IrRuleProvenance, IrSource,
    IrUrlMatcher, LIMI_IR_VERSION,
};
use regex::Regex;

const REDIRECT_BASE_PRIORITY: i32 = 150_000;

fn literal_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9_-]+$").expect("valid literal key regex"))
}

fn literal_alternation_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-zA-Z0-9_-]+(?:\|[a-zA-Z0-9_-]+)*$").expect("valid alternation regex")
    })
}

fn unsupported_js_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bfunction\b|\bBigInt\b").expect("valid unsupported js regex"))
}

fn while_true_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^while\s*\(\s*true\s*\)\s*\{").expect("valid while-true regex"))
}

fn path_replace_block_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?s)const\s+path\s*=\s*\$\.getEncodedPath\(url\)\s*;\s*const\s+newPath\s*=\s*path\.replace\((/.*?/[a-z]*)\s*,\s*('(?:\\.|[^'])*'|"(?:\\.|[^"])*")\)\s*;\s*if\s*\(\s*path\s*!==\s*newPath\s*\)\s*\{\s*url\s*=\s*\$\.setEncodedPath\(url\s*,\s*newPath\)\s*;\s*\}"#,
        )
        .expect("valid path replace block regex")
    })
}

fn inline_path_replace_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\$\.getEncodedPath\(url\)\.replace\((/.*?/[a-z]*)\s*,\s*('(?:\\.|[^'])*'|"(?:\\.|[^"])*")\)$"#,
        )
        .expect("valid inline path replace regex")
    })
}

fn path_prefix_concat_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^('(?:\\.|[^'])*'|"(?:\\.|[^"])*")\s*\+\s*\$\.getEncodedPath\(url\)$"#)
            .expect("valid path prefix concat regex")
    })
}

fn allowed_http_schemes() -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert("http".to_string());
    set.insert("https".to_string());
    set
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrackerSourceRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub script: String,
    pub enabled: bool,
}

/// Parses and compiles `zhanghai/Untracker`'s `BuiltinRuleList.kt` into a declarative `IrModule`.
pub fn compile_untracker_kotlin(kotlin_source: &str, upstream_version: &str) -> IrModule {
    let parsed = parse_builtin_rule_list(kotlin_source);
    compile_untracker_rules(&parsed, upstream_version)
}

pub fn compile_untracker_rules(
    parsed_rules: &[UntrackerSourceRule],
    upstream_version: &str,
) -> IrModule {
    let source = IrSource::Untracker;
    let mut ir_rules = Vec::new();
    let mut groups = Vec::new();
    let mut diagnostics = Vec::new();
    let mut redirect_seq = 0i32;

    for rule in parsed_rules {
        let provenance = vec![IrRuleProvenance {
            source_bit: source.bit(),
            group_key: Some(rule.id.clone()),
            default_enabled: rule.enabled,
        }];
        match transpile_script(rule, &provenance, &mut redirect_seq) {
            Some(compiled) if !compiled.is_empty() => {
                let count = compiled.len() as u32;
                ir_rules.extend(compiled);
                groups.push(IrRuleGroupInfo {
                    source_id: source.id().to_string(),
                    group_key: rule.id.clone(),
                    name: rule.name.clone(),
                    description: rule.description.clone(),
                    default_enabled: rule.enabled,
                    rule_count: count,
                    supported: true,
                });
            }
            _ => {
                groups.push(IrRuleGroupInfo {
                    source_id: source.id().to_string(),
                    group_key: rule.id.clone(),
                    name: rule.name.clone(),
                    description: rule.description.clone(),
                    default_enabled: rule.enabled,
                    rule_count: 0,
                    supported: false,
                });
                diagnostics.push(IrCompileDiagnostic {
                    source_id: source.id().to_string(),
                    group_key: Some(rule.id.clone()),
                    message: format!(
                        "Rule '{}' ({}) uses non-declarative JavaScript and cannot be compiled to Limi IR",
                        rule.name, rule.id
                    ),
                });
            }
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

/// Parses every `Rule(...)` declaration out of `BuiltinRuleList.kt`.
pub fn parse_builtin_rule_list(source: &str) -> Vec<UntrackerSourceRule> {
    let mut results = Vec::new();
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let rest = &source[i..];
        if let Some(after) = rest.strip_prefix("//") {
            i = match after.find('\n') {
                Some(nl) => i + 2 + nl + 1,
                None => len,
            };
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            i = match after.find("*/") {
                Some(end) => i + 2 + end + 2,
                None => len,
            };
            continue;
        }
        if let Some(after) = rest.strip_prefix("\"\"\"") {
            i = match after.find("\"\"\"") {
                Some(end) => i + 3 + end + 3,
                None => len,
            };
            continue;
        }
        if bytes[i] == b'"' {
            i = skip_quoted_string(source, i, b'"');
            continue;
        }

        if rest.starts_with("Rule") {
            let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let mut after = i + 4;
            while after < len && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if before_ok && after < len && bytes[after] == b'(' {
                if let Some(close_idx) = find_matching_delimiter(source, after, b'(', b')') {
                    let args_text = &source[after + 1..close_idx];
                    if let Some(rule) = parse_rule_args(args_text) {
                        results.push(rule);
                    }
                    i = close_idx + 1;
                    continue;
                }
            }
        }
        i += next_char_len(source, i);
    }

    results
}

fn parse_rule_args(args_text: &str) -> Option<UntrackerSourceRule> {
    let entries = split_top_level_commas(args_text);
    let mut id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut description = String::new();
    let mut script: Option<String> = None;
    let mut enabled = true;

    for entry in entries {
        let cleaned = strip_leading_comments(entry).trim();
        if cleaned.is_empty() {
            continue;
        }
        let eq_idx = cleaned.find('=')?;
        if eq_idx == 0 {
            continue;
        }
        let key = cleaned[..eq_idx].trim();
        let raw_value = cleaned[eq_idx + 1..].trim();
        match key {
            "id" => id = parse_kotlin_string_expr(raw_value),
            "name" => name = parse_kotlin_string_expr(raw_value),
            "description" => description = parse_kotlin_string_expr(raw_value).unwrap_or_default(),
            "script" => script = parse_kotlin_string_expr(raw_value),
            "enabled" => enabled = raw_value != "false",
            _ => {}
        }
    }

    let id = id.filter(|s| !s.trim().is_empty())?;
    let name = name.filter(|s| !s.trim().is_empty())?;
    let script = script.filter(|s| !s.trim().is_empty())?;

    Some(UntrackerSourceRule {
        id,
        name,
        description,
        script,
        enabled,
    })
}

fn parse_kotlin_string_expr(expr: &str) -> Option<String> {
    let trimmed = strip_leading_comments(expr).trim();
    if let Some(after_open) = trimmed.strip_prefix("\"\"\"") {
        let end = after_open.find("\"\"\"")?;
        let raw = &after_open[..end];
        let tail = after_open[end + 3..].trim();
        return Some(if tail.contains(".trimIndent()") {
            kotlin_trim_indent(raw)
        } else {
            raw.to_string()
        });
    }
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_open.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next()? {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '$' => out.push('$'),
                    other => out.push(other),
                }
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
    }
    None
}

/// Replicates Kotlin `String.trimIndent()` faithfully (CRLF/LF normalized, drops first/last blank lines).
fn kotlin_trim_indent(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    if lines.first().is_some_and(|l| l.trim().is_empty()) {
        lines.remove(0);
    }
    if lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    let min_indent = lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.bytes().take_while(|b| b.is_ascii_whitespace()).count())
        .min()
        .unwrap_or(0);

    lines
        .into_iter()
        .map(|l| {
            if l.trim().is_empty() {
                ""
            } else if l.len() >= min_indent {
                &l[min_indent..]
            } else {
                l.trim_start()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_leading_comments(text: &str) -> &str {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let rest = &text[i..];
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if let Some(after) = rest.strip_prefix("//") {
            i = match after.find('\n') {
                Some(nl) => i + 2 + nl + 1,
                None => len,
            };
        } else if let Some(after) = rest.strip_prefix("/*") {
            i = match after.find("*/") {
                Some(end) => i + 2 + end + 2,
                None => len,
            };
        } else {
            return rest;
        }
    }
    ""
}

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut start = 0;
    let mut depth = 0usize;
    let mut i = 0;

    while i < len {
        let rest = &text[i..];
        if let Some(after) = rest.strip_prefix("//") {
            i = match after.find('\n') {
                Some(nl) => i + 2 + nl + 1,
                None => len,
            };
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            i = match after.find("*/") {
                Some(end) => i + 2 + end + 2,
                None => len,
            };
            continue;
        }
        if let Some(after) = rest.strip_prefix("\"\"\"") {
            i = match after.find("\"\"\"") {
                Some(end) => i + 3 + end + 3,
                None => len,
            };
            continue;
        }
        match bytes[i] {
            b'"' => {
                i = skip_quoted_string(text, i, b'"');
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += next_char_len(text, i);
    }
    if start < len {
        parts.push(&text[start..]);
    }
    parts
}

// --- Declarative JS-to-Limi-IR transpiler ---

fn transpile_script(
    rule: &UntrackerSourceRule,
    provenance: &[IrRuleProvenance],
    redirect_seq: &mut i32,
) -> Option<Vec<IrRule>> {
    let stripped_owned = strip_js_comments(&rule.script);
    let stripped = stripped_owned.trim();
    if stripped.is_empty() {
        return None;
    }

    if unsupported_js_re().is_match(stripped) {
        return None;
    }

    let unwrapped = unwrap_while_true_loop(stripped);
    let body = unwrapped.as_deref().unwrap_or(stripped);

    if !body.starts_with("if") {
        let actions = parse_action_statements(body)?;
        return Some(emit_rules_for_scopes(
            rule,
            &[IrUrlMatcher::AnyUrl],
            &actions,
            provenance,
            redirect_seq,
            0,
        ));
    }

    let branches = parse_if_else_chain(body)?;
    let mut emitted = Vec::new();
    for (branch_idx, branch) in branches.into_iter().enumerate() {
        let scopes = parse_matches_disjunction(branch.condition)?;
        let actions = parse_action_statements(branch.body)?;
        emitted.extend(emit_rules_for_scopes(
            rule,
            &scopes,
            &actions,
            provenance,
            redirect_seq,
            branch_idx,
        ));
    }
    if emitted.is_empty() {
        None
    } else {
        Some(emitted)
    }
}

fn emit_rules_for_scopes(
    rule: &UntrackerSourceRule,
    scopes: &[IrUrlMatcher],
    actions: &[IrAction],
    provenance: &[IrRuleProvenance],
    redirect_seq: &mut i32,
    branch_idx: usize,
) -> Vec<IrRule> {
    let mut out = Vec::new();
    for (scope_idx, scope) in scopes.iter().enumerate() {
        for (act_idx, action) in actions.iter().enumerate() {
            let priority = if matches!(action, IrAction::UnwrapRedirect { .. }) {
                let p = REDIRECT_BASE_PRIORITY - *redirect_seq;
                *redirect_seq += 1;
                p
            } else {
                0
            };
            out.push(IrRule {
                id: format!("untracker:{}:{branch_idx}:{scope_idx}:{act_idx}", rule.id),
                scope: scope.clone(),
                excludes: Vec::new(),
                action: action.clone(),
                source_mask: IrSource::Untracker.mask(),
                provenances: provenance.to_vec(),
                priority,
            });
        }
    }
    out
}

fn unwrap_while_true_loop(script: &str) -> Option<String> {
    let m = while_true_re().find(script)?;
    let open_brace = script[m.start()..].find('{').map(|o| m.start() + o)?;
    let close_brace = find_matching_delimiter(script, open_brace, b'{', b'}')?;
    let after_loop = script[close_brace + 1..].trim();
    if !after_loop.is_empty() && after_loop != "return url;" && after_loop != "return url" {
        return None;
    }
    let mut inner = script[open_brace + 1..close_brace].trim();
    if let Some(stripped) = inner.strip_suffix("break;") {
        inner = stripped.trim();
    } else if let Some(stripped) = inner.strip_suffix("break") {
        inner = stripped.trim();
    }
    Some(inner.to_string())
}

struct JsIfBranch<'a> {
    condition: &'a str,
    body: &'a str,
}

fn parse_if_else_chain(script: &str) -> Option<Vec<JsIfBranch<'_>>> {
    let mut branches = Vec::new();
    let bytes = script.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }

        if !branches.is_empty() {
            if script[i..].starts_with("else") && (i + 4 == len || !is_ident_byte(bytes[i + 4])) {
                i += 4;
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            } else {
                let rest = script[i..].trim();
                return if rest == "return url;" || rest == "return url" {
                    Some(branches)
                } else {
                    None
                };
            }
        }

        if !script[i..].starts_with("if") || (i + 2 < len && is_ident_byte(bytes[i + 2])) {
            return None;
        }
        i += 2;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'(' {
            return None;
        }
        let cond_close = find_matching_delimiter(script, i, b'(', b')')?;
        let condition = script[i + 1..cond_close].trim();
        i = cond_close + 1;

        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'{' {
            return None;
        }
        let body_close = find_matching_delimiter(script, i, b'{', b'}')?;
        let body = script[i + 1..body_close].trim();
        i = body_close + 1;

        branches.push(JsIfBranch { condition, body });
    }

    if branches.is_empty() {
        None
    } else {
        Some(branches)
    }
}

fn parse_matches_disjunction(condition: &str) -> Option<Vec<IrUrlMatcher>> {
    let clauses = split_top_level_or(condition);
    if clauses.is_empty() {
        return None;
    }
    let mut matchers = Vec::with_capacity(clauses.len());
    for clause in clauses {
        let trimmed = clause.trim();
        let inner = trimmed.strip_prefix("$.matches(")?.strip_suffix(')')?;
        let args = split_js_call_args(inner);
        if args.len() < 2 || args.len() > 5 || args[0].trim() != "url" {
            return None;
        }
        let host_pat = parse_nullable_js_string(args[1])?;
        let path_pat = if args.len() >= 3 {
            parse_nullable_js_string(args[2])?
        } else {
            None
        };
        let query_pat = if args.len() >= 4 {
            parse_nullable_js_string(args[3])?
        } else {
            None
        };
        let frag_pat = if args.len() >= 5 {
            parse_nullable_js_string(args[4])?
        } else {
            None
        };

        if let Some(p) = &host_pat {
            if !is_valid_regex(p) {
                return None;
            }
        }
        if let Some(p) = &path_pat {
            if !is_valid_regex(p) {
                return None;
            }
        }
        if let Some(p) = &query_pat {
            if !is_valid_regex(p) {
                return None;
            }
        }
        if let Some(p) = &frag_pat {
            if !is_valid_regex(p) {
                return None;
            }
        }

        let host = match host_pat {
            None => IrHostMatcher::AnyHost,
            Some(pattern) => IrHostMatcher::RegexHost { pattern },
        };

        matchers.push(IrUrlMatcher::Structured {
            schemes: Vec::new(),
            host,
            path_query_glob: None,
            path_regex: path_pat,
            query_regex: query_pat,
            fragment_regex: frag_pat,
        });
    }
    Some(matchers)
}

fn parse_action_statements(body: &str) -> Option<Vec<IrAction>> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Pattern A: Network manual redirect (3xx Location)
    if trimmed.contains("$.fetch(url")
        && trimmed.contains("redirect: 'manual'")
        && trimmed.contains("location")
    {
        return Some(vec![IrAction::UnwrapRedirect {
            extractor: IrRedirectExtractor::NetworkLocation,
            allowed_schemes: allowed_http_schemes(),
            preserve_outer_query: false,
        }]);
    }

    // Pattern B: Network body regex extraction (e.g. tb.cn)
    if trimmed.contains("$.fetch(url)") && trimmed.contains(".exec(response.body)") {
        let regex_lit = extract_first_js_regex_literal(trimmed)?;
        if !is_valid_regex(&regex_lit.pattern) {
            return None;
        }
        return Some(vec![IrAction::UnwrapRedirect {
            extractor: IrRedirectExtractor::NetworkBodyRegex {
                pattern: regex_lit.pattern,
            },
            allowed_schemes: allowed_http_schemes(),
            preserve_outer_query: false,
        }]);
    }

    let mut actions = Vec::new();
    let mut remaining = trimmed.to_string();

    if let Some(caps) = path_replace_block_re().captures(&remaining) {
        let full = caps.get(0)?;
        let js_regex = parse_js_regex_literal(caps.get(1)?.as_str())?;
        let repl = parse_js_string_literal(caps.get(2)?.as_str())?;
        if !is_valid_regex(&js_regex.pattern) {
            return None;
        }
        actions.push(IrAction::PathRewrite {
            pattern: js_regex.pattern,
            replacement: repl,
            case_insensitive: js_regex.flags.contains('i'),
        });
        remaining.replace_range(full.start()..full.end(), "");
    }

    for stmt in split_js_statements(remaining.trim()) {
        let s = stmt.trim();
        if s.is_empty() || s == "return url" {
            continue;
        }
        let expr = if let Some(e) = s.strip_prefix("return ") {
            e.trim()
        } else if let Some(e) = s.strip_prefix("url = ") {
            e.trim()
        } else if let Some(e) = s.strip_prefix("url=") {
            e.trim()
        } else {
            return None;
        };
        actions.extend(parse_single_action_expr(expr)?);
    }

    if actions.is_empty() {
        None
    } else {
        Some(actions)
    }
}

fn parse_single_action_expr(expr: &str) -> Option<Vec<IrAction>> {
    // 1. $.getQueryParameter(url, 'param')
    if let Some(inner) = expr
        .strip_prefix("$.getQueryParameter(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = split_js_call_args(inner);
        if args.len() != 2 || args[0].trim() != "url" {
            return None;
        }
        let param = parse_js_string_literal(args[1].trim())?;
        return Some(vec![IrAction::UnwrapRedirect {
            extractor: IrRedirectExtractor::QueryParam {
                param,
                base64_url: false,
            },
            allowed_schemes: allowed_http_schemes(),
            preserve_outer_query: false,
        }]);
    }

    // 2. $.setEncodedQuery(url, null)
    if let Some(inner) = expr
        .strip_prefix("$.setEncodedQuery(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = split_js_call_args(inner);
        if args.len() == 2 && args[0].trim() == "url" && args[1].trim() == "null" {
            return Some(vec![IrAction::RetainParams {
                retain_exact_keys: BTreeSet::new(),
                retain_key_regex: None,
                target: IrParamTarget::Query,
            }]);
        }
        return None;
    }

    // 3. $.retainQueryParameters(url, 'pattern'[, null])
    if let Some(inner) = expr
        .strip_prefix("$.retainQueryParameters(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = split_js_call_args(inner);
        if !(2..=3).contains(&args.len()) || args[0].trim() != "url" {
            return None;
        }
        if args.len() == 3 && !matches!(args[2].trim(), "null" | "undefined") {
            return None;
        }
        let key_pat = parse_js_string_literal(args[1].trim())?;
        if !is_valid_regex(&key_pat) {
            return None;
        }
        let action = if literal_alternation_re().is_match(&key_pat) {
            IrAction::RetainParams {
                retain_exact_keys: key_pat.split('|').map(|s| s.to_lowercase()).collect(),
                retain_key_regex: None,
                target: IrParamTarget::Query,
            }
        } else {
            IrAction::RetainParams {
                retain_exact_keys: BTreeSet::new(),
                retain_key_regex: Some(key_pat),
                target: IrParamTarget::Query,
            }
        };
        return Some(vec![action]);
    }

    // 4. $.removeQueryParameters(url, 'keyPattern'[, 'valuePattern'])
    if let Some(inner) = expr
        .strip_prefix("$.removeQueryParameters(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = split_js_call_args(inner);
        if !(2..=3).contains(&args.len()) || args[0].trim() != "url" {
            return None;
        }
        let key_pat = parse_js_string_literal(args[1].trim())?;
        let val_pat = if args.len() == 3 {
            parse_nullable_js_string(args[2])?
        } else {
            None
        };
        if !is_valid_regex(&key_pat) {
            return None;
        }
        if let Some(vp) = &val_pat {
            if !is_valid_regex(vp) {
                return None;
            }
        }

        if literal_key_re().is_match(&key_pat) {
            return Some(vec![IrAction::StripParam {
                matcher: IrParamMatcher::Exact {
                    name: key_pat.to_lowercase(),
                },
                value_pattern: val_pat,
                target: IrParamTarget::Query,
            }]);
        }
        if literal_alternation_re().is_match(&key_pat) {
            return Some(
                key_pat
                    .split('|')
                    .map(|lit| IrAction::StripParam {
                        matcher: IrParamMatcher::Exact {
                            name: lit.to_lowercase(),
                        },
                        value_pattern: val_pat.clone(),
                        target: IrParamTarget::Query,
                    })
                    .collect(),
            );
        }
        return Some(vec![IrAction::StripParam {
            matcher: IrParamMatcher::RegexParam {
                pattern: key_pat,
                case_insensitive: true,
            },
            value_pattern: val_pat,
            target: IrParamTarget::Query,
        }]);
    }

    // 5. $.setHost(url, 'old.reddit.com')
    if let Some(inner) = expr
        .strip_prefix("$.setHost(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = split_js_call_args(inner);
        if args.len() != 2 || args[0].trim() != "url" {
            return None;
        }
        let new_host = parse_js_string_literal(args[1].trim())?;
        return Some(vec![IrAction::HostRewrite {
            new_host,
            path_prefix: None,
        }]);
    }

    // 6. $.setEncodedPath(...)
    if let Some(inner) = expr
        .strip_prefix("$.setEncodedPath(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = split_js_call_args(inner);
        if args.len() != 2 {
            return None;
        }
        let target_url_expr = args[0].trim();
        let new_path_expr = args[1].trim();

        // 6a. Inline path replace
        if target_url_expr == "url" {
            if let Some(caps) = inline_path_replace_re().captures(new_path_expr) {
                let js_regex = parse_js_regex_literal(caps.get(1)?.as_str())?;
                let repl = parse_js_string_literal(caps.get(2)?.as_str())?;
                if !is_valid_regex(&js_regex.pattern) {
                    return None;
                }
                return Some(vec![IrAction::PathRewrite {
                    pattern: js_regex.pattern,
                    replacement: repl,
                    case_insensitive: js_regex.flags.contains('i'),
                }]);
            }
        }

        // 6b. Combined host rewrite + path prefix
        if let Some(host_inner) = target_url_expr
            .strip_prefix("$.setHost(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let host_args = split_js_call_args(host_inner);
            if host_args.len() == 2 && host_args[0].trim() == "url" {
                let new_host = parse_js_string_literal(host_args[1].trim())?;
                if let Some(caps) = path_prefix_concat_re().captures(new_path_expr) {
                    let prefix = parse_js_string_literal(caps.get(1)?.as_str())?;
                    return Some(vec![IrAction::HostRewrite {
                        new_host,
                        path_prefix: Some(prefix),
                    }]);
                }
            }
        }
    }

    None
}

// --- Lightweight JS lexer helpers ---

struct JsRegexLiteral {
    pattern: String,
    flags: String,
}

fn parse_nullable_js_string(token: &str) -> Option<Option<String>> {
    let trimmed = token.trim();
    if trimmed == "null" || trimmed == "undefined" {
        return Some(None);
    }
    parse_js_string_literal(trimmed).map(Some)
}

fn parse_js_string_literal(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let quote = bytes[0];
    if (quote != b'\'' && quote != b'"') || bytes[bytes.len() - 1] != quote {
        return None;
    }
    let inner = &token[1..token.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn parse_js_regex_literal(token: &str) -> Option<JsRegexLiteral> {
    let trimmed = token.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let end = find_regex_end(trimmed, 0)?;
    let raw_pattern = trimmed[1..end].replace(r"\/", "/");
    let flags = trimmed[end + 1..].to_string();
    Some(JsRegexLiteral {
        pattern: raw_pattern,
        flags,
    })
}

fn extract_first_js_regex_literal(script: &str) -> Option<JsRegexLiteral> {
    let bytes = script.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        match bytes[i] {
            b'\'' | b'"' => {
                i = skip_quoted_string(script, i, bytes[i]);
                continue;
            }
            b'/' => {
                if let Some(end) = find_regex_end(script, i) {
                    let mut flag_end = end + 1;
                    while flag_end < len && bytes[flag_end].is_ascii_alphabetic() {
                        flag_end += 1;
                    }
                    return parse_js_regex_literal(&script[i..flag_end]);
                }
            }
            _ => {}
        }
        i += next_char_len(script, i);
    }
    None
}

fn find_regex_end(text: &str, start_slash: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = start_slash + 1;
    let mut in_class = false;
    while i < len {
        match bytes[i] {
            b'\\' if i + 1 < len => {
                i += 1 + next_char_len(text, i + 1);
                continue;
            }
            b'\n' | b'\r' => return None,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return Some(i),
            _ => {}
        }
        i += next_char_len(text, i);
    }
    None
}

fn split_top_level_or(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = expr.as_bytes();
    let len = bytes.len();
    let mut start = 0;
    let mut depth = 0usize;
    let mut i = 0;
    while i < len {
        match bytes[i] {
            b'\'' | b'"' => {
                i = skip_quoted_string(expr, i, bytes[i]);
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && expr[i..].starts_with("||") => {
                parts.push(&expr[start..i]);
                start = i + 2;
                i += 2;
                continue;
            }
            _ => {}
        }
        i += next_char_len(expr, i);
    }
    parts.push(&expr[start..]);
    parts
}

fn split_js_call_args(args_text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = args_text.as_bytes();
    let len = bytes.len();
    let mut start = 0;
    let mut depth = 0usize;
    let mut i = 0;
    while i < len {
        match bytes[i] {
            b'\'' | b'"' => {
                i = skip_quoted_string(args_text, i, bytes[i]);
                continue;
            }
            b'/' if is_regex_literal_start(args_text, i) => {
                if let Some(end) = find_regex_end(args_text, i) {
                    i = end + 1;
                    continue;
                }
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&args_text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += next_char_len(args_text, i);
    }
    if start <= len {
        let tail = &args_text[start..];
        if !tail.trim().is_empty() {
            parts.push(tail);
        }
    }
    parts
}

fn split_js_statements(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut start = 0;
    let mut depth = 0usize;
    let mut i = 0;
    while i < len {
        match bytes[i] {
            b'\'' | b'"' => {
                i = skip_quoted_string(text, i, bytes[i]);
                continue;
            }
            b'/' if is_regex_literal_start(text, i) => {
                if let Some(end) = find_regex_end(text, i) {
                    i = end + 1;
                    continue;
                }
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b';' if depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += next_char_len(text, i);
    }
    if start < len {
        parts.push(&text[start..]);
    }
    parts
}

fn strip_js_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let rest = &text[i..];
        match bytes[i] {
            b'\'' | b'"' => {
                let next = skip_quoted_string(text, i, bytes[i]);
                out.push_str(&text[i..next]);
                i = next;
            }
            _ if rest.starts_with("//") => {
                i = match rest[2..].find('\n') {
                    Some(nl) => i + 2 + nl,
                    None => len,
                };
            }
            _ if rest.starts_with("/*") => {
                i = match rest[2..].find("*/") {
                    Some(end) => i + 2 + end + 2,
                    None => len,
                };
            }
            b'/' if is_regex_literal_start(text, i) => {
                if let Some(end) = find_regex_end(text, i) {
                    out.push_str(&text[i..=end]);
                    i = end + 1;
                } else {
                    out.push('/');
                    i += 1;
                }
            }
            _ => {
                let step = next_char_len(text, i);
                out.push_str(&text[i..i + step]);
                i += step;
            }
        }
    }
    out
}

fn find_matching_delimiter(text: &str, open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut depth = 0usize;
    let mut i = open_idx;

    while i < len {
        let rest = &text[i..];
        if let Some(after) = rest.strip_prefix("\"\"\"") {
            i = match after.find("\"\"\"") {
                Some(end) => i + 3 + end + 3,
                None => len,
            };
            continue;
        }
        if let Some(after) = rest.strip_prefix("//") {
            i = match after.find('\n') {
                Some(nl) => i + 2 + nl + 1,
                None => len,
            };
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            i = match after.find("*/") {
                Some(end) => i + 2 + end + 2,
                None => len,
            };
            continue;
        }
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_quoted_string(text, i, bytes[i]);
                continue;
            }
            b'/' if is_regex_literal_start(text, i) => {
                if let Some(end) = find_regex_end(text, i) {
                    i = end + 1;
                    continue;
                }
            }
            b if b == open => depth += 1,
            b if b == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += next_char_len(text, i);
    }
    None
}

fn is_regex_literal_start(text: &str, slash_idx: usize) -> bool {
    let bytes = text.as_bytes();
    if slash_idx + 1 >= bytes.len() {
        return false;
    }
    let next = bytes[slash_idx + 1];
    if next == b'/' || next == b'*' {
        return false;
    }
    let mut prev = slash_idx;
    while prev > 0 {
        prev -= 1;
        if !bytes[prev].is_ascii_whitespace() {
            return matches!(
                bytes[prev],
                b'(' | b',' | b'=' | b':' | b'[' | b'!' | b'&' | b'|' | b'?' | b'{' | b';'
            );
        }
    }
    true
}

fn skip_quoted_string(text: &str, start: usize, quote: u8) -> usize {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if bytes[i] == b'\\' && i + 1 < len {
            i += 1 + next_char_len(text, i + 1);
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += next_char_len(text, i);
    }
    len
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn next_char_len(s: &str, byte_idx: usize) -> usize {
    s[byte_idx..].chars().next().map_or(1, char::len_utf8)
}
