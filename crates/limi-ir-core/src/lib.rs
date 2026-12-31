//! Core declarative Intermediate Representation (IR v1), deduplicating linker,
//! and indexed runtime for Limi URL cleaning across Android, HarmonyOS, and desktop.

pub mod linker;
pub mod model;
pub mod regex_engine;
pub mod runtime;
pub mod url_util;

pub use linker::LimiIrLinker;
pub use model::{
    IrAction, IrAppliedRuleTrace, IrBundle, IrCleanResult, IrCompileDiagnostic, IrConflictPolicy,
    IrHostMatcher, IrModule, IrModuleMeta, IrParamMatcher, IrParamTarget, IrRedirectExtractor,
    IrRule, IrRuleGroupInfo, IrRuleProvenance, IrSource, IrSourceExemption, IrUrlMatcher,
    RuleOverrides, LIMI_IR_VERSION,
};
pub use regex_engine::{is_valid_regex, CompiledRegex};
pub use runtime::{IrNetworkResolver, LimiIrRuntime};
pub use url::Url;
