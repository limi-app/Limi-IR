use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use regex::Regex;
use url::Url;

const MAX_DECODE_PASSES: usize = 10;

fn url_scheme_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*$").expect("valid scheme regex"))
}

fn scheme_prefix_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(//)?").expect("valid prefix regex"))
}

/// Returns true if `url_str` starts with a real URL scheme, while avoiding false positives
/// on scheme-less `host:port` forms such as `localhost:8080/api` or `a.com:8443/page`.
pub fn has_url_scheme(url_str: &str) -> bool {
    let Some(colon_idx) = url_str.find(':') else {
        return false;
    };
    if colon_idx == 0 {
        return false;
    }
    let candidate = &url_str[..colon_idx];
    if !url_scheme_regex().is_match(candidate) {
        return false;
    }
    // Exclude `domain.tld:port` (valid URL schemes do not contain dots in Limi's rule set).
    if candidate.contains('.') {
        return false;
    }
    if candidate.eq_ignore_ascii_case("localhost") {
        return false;
    }
    // Exclude `intranet:8080` where the token immediately following `:` is a pure numeric port.
    let after_colon = &url_str[colon_idx + 1..];
    let port_part = after_colon
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    true
}

/// Prepends `http://` when `url_str` has no explicit URL scheme.
pub fn ensure_url_scheme(url_str: &str) -> String {
    if has_url_scheme(url_str) {
        url_str.to_string()
    } else {
        format!("http://{url_str}")
    }
}

/// Restores original scheme-less style if the input URL originally had no scheme.
pub fn apply_original_scheme_style(result: &str, had_scheme: bool) -> String {
    if had_scheme || !has_url_scheme(result) {
        result.to_string()
    } else {
        scheme_prefix_regex().replace(result, "").into_owned()
    }
}

/// Resolves an HTTP `Location` header (absolute, scheme-relative, root-relative,
/// directory-relative, query-only, or fragment-only) against `base` per RFC 3986.
pub fn resolve_redirect(base: &Url, location: &str) -> Option<Url> {
    let trimmed = location.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F)
    {
        return None;
    }
    base.join(trimmed).ok()
}

/// Decodes `%XX` sequences into UTF-8 (lossy on invalid byte sequences), leaving `+` untouched.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes `application/x-www-form-urlencoded` query keys/values (`+` -> space, `%XX` -> byte).
pub fn form_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Repeatedly percent-decodes up to `MAX_DECODE_PASSES` passes until reaching a fixpoint.
pub fn recursive_percent_decode(raw: &str) -> String {
    let mut current = percent_decode(raw);
    for _ in 1..MAX_DECODE_PASSES {
        let next = percent_decode(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

/// Decodes standard or URL-safe Base64 (with or without padding) into a UTF-8 string.
pub fn decode_base64_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut normalized: String = trimmed
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let rem = normalized.len() % 4;
    if rem > 0 {
        for _ in 0..(4 - rem) {
            normalized.push('=');
        }
    }
    let bytes = STANDARD.decode(normalized.as_bytes()).ok()?;
    String::from_utf8(bytes).ok()
}

/// Parsed raw `&`-separated query pair preserving exact original bytes for lossless rebuilding.
#[derive(Debug, Clone)]
pub struct RawQueryPair<'a> {
    pub raw: &'a str,
    pub decoded_key: String,
    pub decoded_key_lower: String,
    pub decoded_value: String,
}

/// Splits a raw query string on `&` without mutating or re-encoding surviving parameters.
pub fn split_raw_query_pairs(raw_query: &str) -> Vec<RawQueryPair<'_>> {
    if raw_query.is_empty() {
        return Vec::new();
    }
    raw_query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (raw_k, raw_v) = match part.find('=') {
                Some(eq) => (&part[..eq], &part[eq + 1..]),
                None => (part, ""),
            };
            let decoded_key = form_decode(raw_k);
            let decoded_key_lower = decoded_key.to_lowercase();
            let decoded_value = form_decode(raw_v);
            RawQueryPair {
                raw: part,
                decoded_key,
                decoded_key_lower,
                decoded_value,
            }
        })
        .collect()
}

/// Finds the first query parameter matching `param_name` (exact case first, then case-insensitive).
pub fn find_query_param_ignore_case(url: &Url, param_name: &str) -> Option<String> {
    let raw_query = url.query()?;
    let pairs = split_raw_query_pairs(raw_query);
    if let Some(exact) = pairs.iter().find(|p| p.decoded_key == param_name) {
        return Some(exact.decoded_value.clone());
    }
    let lower = param_name.to_lowercase();
    pairs
        .into_iter()
        .find(|p| p.decoded_key_lower == lower)
        .map(|p| p.decoded_value)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
