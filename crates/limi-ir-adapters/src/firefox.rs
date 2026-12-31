use std::collections::BTreeSet;

use limi_ir_core::{
    IrAction, IrHostMatcher, IrModule, IrParamMatcher, IrParamTarget, IrRule, IrRuleProvenance,
    IrSource, IrSourceExemption, IrUrlMatcher, LIMI_IR_VERSION,
};
use serde::Deserialize;

use crate::deserialize_null_default;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirefoxQueryStrippingData {
    pub strip_list: BTreeSet<String>,
    pub allow_list: BTreeSet<String>,
    pub last_modified: u64,
}

#[derive(Debug, Deserialize)]
struct RemoteSettingsResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    data: Vec<RemoteSettingsRecord>,
}

#[derive(Debug, Deserialize)]
struct RemoteSettingsRecord {
    #[serde(
        default,
        rename = "stripList",
        deserialize_with = "deserialize_null_default"
    )]
    strip_list: Vec<String>,
    #[serde(
        default,
        rename = "allowList",
        deserialize_with = "deserialize_null_default"
    )]
    allow_list: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    last_modified: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    deleted: bool,
}

/// Parses Mozilla Firefox Remote Settings `query-stripping/records` JSON, skipping `deleted` tombstones.
pub fn parse_firefox_json(raw: &str) -> Result<FirefoxQueryStrippingData, serde_json::Error> {
    let response: RemoteSettingsResponse = serde_json::from_str(raw)?;
    let mut strip_list = BTreeSet::new();
    let mut allow_list = BTreeSet::new();
    let mut last_modified = 0u64;

    for record in response.data {
        if record.deleted {
            continue;
        }
        for param in record.strip_list {
            let trimmed = param.trim().to_lowercase();
            if !trimmed.is_empty() {
                strip_list.insert(trimmed);
            }
        }
        for host in record.allow_list {
            let trimmed = host.trim().to_lowercase();
            let norm = trimmed.trim_start_matches('.');
            if !norm.is_empty() {
                allow_list.insert(norm.to_string());
            }
        }
        last_modified = last_modified.max(record.last_modified);
    }

    Ok(FirefoxQueryStrippingData {
        strip_list,
        allow_list,
        last_modified,
    })
}

/// Compiles raw Firefox Remote Settings JSON into a declarative `IrModule`.
/// Returns an empty `IrModule` when `raw` is blank or malformed.
pub fn compile_firefox_json(raw: &str) -> IrModule {
    if raw.trim().is_empty() {
        return IrModule::empty(IrSource::Firefox);
    }
    match parse_firefox_json(raw) {
        Ok(data) => compile_firefox_lists(
            data.strip_list.iter().map(String::as_str),
            data.allow_list.iter().map(String::as_str),
            data.last_modified,
        ),
        Err(_) => IrModule::empty(IrSource::Firefox),
    }
}

/// Compiles already-extracted Firefox strip/allow lists into a declarative `IrModule`.
pub fn compile_firefox_lists<'a, I1, I2>(
    strip_list: I1,
    allow_list: I2,
    last_modified: u64,
) -> IrModule
where
    I1: IntoIterator<Item = &'a str>,
    I2: IntoIterator<Item = &'a str>,
{
    let source = IrSource::Firefox;
    let provenance = vec![IrRuleProvenance {
        source_bit: source.bit(),
        group_key: None,
        default_enabled: true,
    }];

    let mut normalized_strip = BTreeSet::new();
    for item in strip_list {
        let key = item.trim().to_lowercase();
        if !key.is_empty() {
            normalized_strip.insert(key);
        }
    }

    let rules = normalized_strip
        .into_iter()
        .map(|param| IrRule {
            id: format!("firefox:{param}"),
            scope: IrUrlMatcher::AnyUrl,
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Exact { name: param },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: source.mask(),
            provenances: provenance.clone(),
            priority: 0,
        })
        .collect();

    let mut normalized_allow = BTreeSet::new();
    for host in allow_list {
        let trimmed = host.trim().to_lowercase();
        let norm = trimmed.trim_start_matches('.');
        if !norm.is_empty() {
            normalized_allow.insert(norm.to_string());
        }
    }

    let source_exemptions = normalized_allow
        .into_iter()
        .map(|allowed_host| IrSourceExemption {
            scope: IrUrlMatcher::Structured {
                schemes: Vec::new(),
                host: IrHostMatcher::Suffix {
                    suffix: allowed_host,
                },
                path_query_glob: None,
                path_regex: None,
                query_regex: None,
                fragment_regex: None,
            },
            source_mask: source.mask(),
        })
        .collect();

    IrModule {
        ir_version: LIMI_IR_VERSION,
        source,
        upstream_version: if last_modified > 0 {
            last_modified.to_string()
        } else {
            String::new()
        },
        groups: Vec::new(),
        rules,
        source_exemptions,
        diagnostics: Vec::new(),
    }
}
