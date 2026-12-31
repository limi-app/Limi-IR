use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Current Limi IR wire schema version.
pub const LIMI_IR_VERSION: u32 = 1;

fn default_ir_version() -> u32 {
    LIMI_IR_VERSION
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn default_http_schemes() -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert("http".to_string());
    set.insert("https".to_string());
    set
}

fn default_https_scheme() -> String {
    "https".to_string()
}

/// Stable bit-indexed identifier for every built-in and cloud rule source.
///
/// Bits `0..=7` are assigned to official sources; bits `8..=31` remain available
/// for future sources or user-defined rule packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrSource {
    Utm,
    UtmEnhanced,
    Firefox,
    BraveCleanUrls,
    BraveDebounce,
    BraveQueryFilter,
    ClearUrls,
    Untracker,
}

impl IrSource {
    pub const ALL: [IrSource; 8] = [
        IrSource::Utm,
        IrSource::UtmEnhanced,
        IrSource::Firefox,
        IrSource::BraveCleanUrls,
        IrSource::BraveDebounce,
        IrSource::BraveQueryFilter,
        IrSource::ClearUrls,
        IrSource::Untracker,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            IrSource::Utm => "utm",
            IrSource::UtmEnhanced => "utm_enhanced",
            IrSource::Firefox => "firefox",
            IrSource::BraveCleanUrls => "brave_clean_urls",
            IrSource::BraveDebounce => "brave_debounce",
            IrSource::BraveQueryFilter => "brave_query_filter",
            IrSource::ClearUrls => "clear_urls",
            IrSource::Untracker => "untracker",
        }
    }

    pub const fn bit(self) -> u8 {
        match self {
            IrSource::Utm => 0,
            IrSource::UtmEnhanced => 1,
            IrSource::Firefox => 2,
            IrSource::BraveCleanUrls => 3,
            IrSource::BraveDebounce => 4,
            IrSource::BraveQueryFilter => 5,
            IrSource::ClearUrls => 6,
            IrSource::Untracker => 7,
        }
    }

    pub const fn mask(self) -> u32 {
        1u32 << self.bit()
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }

    pub fn from_bit(bit: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.bit() == bit)
    }
}

/// Conflict resolution policy when one source strips a parameter and another exempts the URL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrConflictPolicy {
    /// Strictly equivalent to running each enabled source independently.
    #[default]
    PerSourceExact,
    /// Conservative safety mode: if any enabled source exempts this URL, keep the parameter.
    ExemptionWins,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IrParamTarget {
    #[default]
    Query,
    Fragment,
    Both,
}

impl IrParamTarget {
    pub const fn includes_query(self) -> bool {
        matches!(self, IrParamTarget::Query | IrParamTarget::Both)
    }

    pub const fn includes_fragment(self) -> bool {
        matches!(self, IrParamTarget::Fragment | IrParamTarget::Both)
    }
}

/// Declarative host matcher expressing what hosts match without leaking runtime indexing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrHostMatcher {
    #[default]
    #[serde(rename = "any")]
    AnyHost,
    Exact {
        host: String,
    },
    /// Matches `suffix` itself or any subdomain `*.<suffix>`.
    Suffix {
        suffix: String,
    },
    /// Wildcard host glob (e.g. `*.amazon.*`, `www.google.*`).
    Glob {
        pattern: String,
    },
    /// Full-host case-insensitive regex (e.g. Untracker `$.matches` host pattern).
    #[serde(rename = "regex")]
    RegexHost {
        pattern: String,
    },
}

/// Declarative URL scope matcher.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrUrlMatcher {
    #[default]
    #[serde(rename = "any")]
    AnyUrl,
    #[serde(rename_all = "camelCase")]
    Structured {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        schemes: Vec<String>,
        #[serde(default)]
        host: IrHostMatcher,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_query_glob: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_regex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query_regex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fragment_regex: Option<String>,
    },
    /// Full-URL substring regex escape hatch (e.g. ClearURLs `urlPattern` / `exceptions`).
    #[serde(rename = "regex", rename_all = "camelCase")]
    FullRegex {
        pattern: String,
        #[serde(default = "default_true")]
        case_insensitive: bool,
    },
}

/// Declarative query/fragment parameter key selector.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrParamMatcher {
    Exact {
        name: String,
    },
    Prefix {
        value: String,
    },
    #[serde(rename = "regex", rename_all = "camelCase")]
    RegexParam {
        pattern: String,
        #[serde(default = "default_true")]
        case_insensitive: bool,
    },
}

/// Declarative redirect target extraction strategy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrRedirectExtractor {
    #[serde(rename_all = "camelCase")]
    QueryParam {
        param: String,
        #[serde(default)]
        base64_url: bool,
    },
    #[serde(rename_all = "camelCase")]
    PathRegex {
        pattern: String,
        #[serde(default = "default_https_scheme")]
        prepend_scheme: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    UrlRegexCapture {
        pattern: String,
        #[serde(default = "default_true")]
        recursive_percent_decode: bool,
    },
    /// Expands tracking short links by inspecting HTTP 3xx `Location` headers via platform I/O.
    NetworkLocation,
    /// Expands tracking short links by extracting capture group 1 from HTTP response body.
    NetworkBodyRegex { pattern: String },
}

/// Declarative transformation action performed by a matched `IrRule`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrAction {
    #[serde(rename_all = "camelCase")]
    StripParam {
        matcher: IrParamMatcher,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value_pattern: Option<String>,
        #[serde(default)]
        target: IrParamTarget,
    },
    /// Whitelist query/fragment filter: retains only keys matching `retain_exact_keys` or
    /// `retain_key_regex`. When both are empty/None, strips all parameters in `target`.
    #[serde(rename_all = "camelCase")]
    RetainParams {
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        retain_exact_keys: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retain_key_regex: Option<String>,
        #[serde(default)]
        target: IrParamTarget,
    },
    #[serde(rename_all = "camelCase")]
    UnwrapRedirect {
        extractor: IrRedirectExtractor,
        #[serde(default = "default_http_schemes")]
        allowed_schemes: BTreeSet<String>,
        #[serde(default)]
        preserve_outer_query: bool,
    },
    #[serde(rename_all = "camelCase")]
    RawRewrite {
        pattern: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        replacement: String,
        #[serde(default = "default_true")]
        case_insensitive: bool,
    },
    #[serde(rename_all = "camelCase")]
    PathRewrite {
        pattern: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        replacement: String,
        #[serde(default = "default_true")]
        case_insensitive: bool,
    },
    #[serde(rename_all = "camelCase")]
    HostRewrite {
        new_host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_prefix: Option<String>,
    },
}

/// Provenance linking a deduplicated `IrRule` back to its originating source and optional group.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrRuleProvenance {
    pub source_bit: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub default_enabled: bool,
}

impl IrRuleProvenance {
    pub const fn source_mask(&self) -> u32 {
        1u32 << self.source_bit
    }
}

/// Metadata for a native rule group inside a source (e.g. ClearURLs provider or Untracker rule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrRuleGroupInfo {
    pub source_id: String,
    pub group_key: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default = "default_true")]
    pub default_enabled: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub rule_count: u32,
    #[serde(default = "default_true")]
    pub supported: bool,
}

impl IrRuleGroupInfo {
    pub fn full_key(&self) -> String {
        format!("{}:{}", self.source_id, self.group_key)
    }
}

/// Source-wide exemption (e.g. Firefox `allowList`) decoupled from individual rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrSourceExemption {
    pub scope: IrUrlMatcher,
    pub source_mask: u32,
}

/// Single declarative rule inside an `IrModule` or deduplicated `IrBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrRule {
    pub id: String,
    pub scope: IrUrlMatcher,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excludes: Vec<IrUrlMatcher>,
    pub action: IrAction,
    pub source_mask: u32,
    pub provenances: Vec<IrRuleProvenance>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrCompileDiagnostic {
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    pub message: String,
}

/// Per-source declarative compilation unit produced on-device by each source adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrModule {
    #[serde(default = "default_ir_version")]
    pub ir_version: u32,
    pub source: IrSource,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<IrRuleGroupInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<IrRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_exemptions: Vec<IrSourceExemption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<IrCompileDiagnostic>,
}

impl IrModule {
    pub fn empty(source: IrSource) -> Self {
        Self {
            ir_version: LIMI_IR_VERSION,
            source,
            upstream_version: String::new(),
            groups: Vec::new(),
            rules: Vec::new(),
            source_exemptions: Vec::new(),
            diagnostics: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrModuleMeta {
    pub source_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_version: String,
    #[serde(default)]
    pub raw_rule_count: u32,
    #[serde(default)]
    pub group_count: u32,
}

/// Linked, canonicalized, deduplicated declarative IR bundle.
/// Contains zero platform/runtime state so runtimes across Android, HarmonyOS, iOS, or Desktop
/// can index and execute it independently.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrBundle {
    #[serde(default = "default_ir_version")]
    pub ir_version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub modules: BTreeMap<String, IrModuleMeta>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups_by_source: BTreeMap<String, Vec<IrRuleGroupInfo>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<IrRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_exemptions: Vec<IrSourceExemption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<IrCompileDiagnostic>,
}

/// Overlay patch capturing user's granular per-group toggles without mutating synced upstream rules.
///
/// Keys use `"<sourceId>:<groupKey>"` (e.g. `"clear_urls:amazon"`, `"untracker:7edf803f-..."`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleOverrides {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled_groups: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub enabled_default_off_groups: BTreeSet<String>,
}

impl RuleOverrides {
    pub fn is_group_enabled(
        &self,
        source_id: &str,
        group_key: &str,
        default_enabled: bool,
    ) -> bool {
        let full_key = format!("{source_id}:{group_key}");
        if default_enabled {
            !self.disabled_groups.contains(&full_key)
        } else {
            self.enabled_default_off_groups.contains(&full_key)
        }
    }

    pub fn set_group_enabled(
        &mut self,
        source_id: &str,
        group_key: &str,
        default_enabled: bool,
        enabled: bool,
    ) {
        let full_key = format!("{source_id}:{group_key}");
        if default_enabled {
            self.enabled_default_off_groups.remove(&full_key);
            if enabled {
                self.disabled_groups.remove(&full_key);
            } else {
                self.disabled_groups.insert(full_key);
            }
        } else {
            self.disabled_groups.remove(&full_key);
            if enabled {
                self.enabled_default_off_groups.insert(full_key);
            } else {
                self.enabled_default_off_groups.remove(&full_key);
            }
        }
    }

    pub fn reset_source(&mut self, source_id: &str) {
        let prefix = format!("{source_id}:");
        self.disabled_groups.retain(|k| !k.starts_with(&prefix));
        self.enabled_default_off_groups
            .retain(|k| !k.starts_with(&prefix));
    }

    pub fn set_all_groups_for_source(&mut self, groups: &[IrRuleGroupInfo], enabled: bool) {
        for group in groups {
            if !group.supported {
                continue;
            }
            self.set_group_enabled(
                &group.source_id,
                &group.group_key,
                group.default_enabled,
                enabled,
            );
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrAppliedRuleTrace {
    pub stage: String,
    pub rule_id: String,
    pub source_mask: u32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IrCleanResult {
    pub cleaned_url: String,
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traces: Vec<IrAppliedRuleTrace>,
}
