//! On-device compilers translating all upstream URL-cleaning rule formats
//! (Builtin UTM, Firefox Remote Settings, Brave Clean URLs / Query Filter / Debounce,
//! ClearURLs.xyz, and zhanghai/Untracker) into declarative `limi-ir-core` modules,
//! plus a thread-safe incremental caching engine (`LimiIrEngine`).

pub mod brave;
pub mod builtin;
pub mod clearurls;
pub mod engine;
pub mod firefox;
pub mod untracker;

pub use brave::{
    compile_brave_clean_urls_json, compile_brave_debounce_json, compile_brave_query_filter_json,
    parse_url_pattern_to_ir, BraveDebounceRule, BraveQueryRule,
};
pub use builtin::{utm_enhanced_module, utm_module};
pub use clearurls::{compile_clearurls_json, ClearUrlsCatalog, ClearUrlsProvider};
pub use engine::{IrSourceInputs, LimiIrEngine};
pub use firefox::{compile_firefox_json, compile_firefox_lists, FirefoxQueryStrippingData};
pub use untracker::{compile_untracker_kotlin, parse_builtin_rule_list, UntrackerSourceRule};

use serde::{Deserialize, Deserializer};

/// Tolerates JSON `null` values by substituting `T::default()` (matching `coerceInputValues`).
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
