use limi_ir_core::{
    IrAction, IrModule, IrParamMatcher, IrParamTarget, IrRule, IrRuleProvenance, IrSource,
    IrUrlMatcher, LIMI_IR_VERSION,
};

const UTM_PARAMS: [&str; 5] = [
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
];

/// Compiles Limi's built-in standard UTM rule set into an `IrModule`.
pub fn utm_module() -> IrModule {
    let source = IrSource::Utm;
    let provenance = vec![IrRuleProvenance {
        source_bit: source.bit(),
        group_key: None,
        default_enabled: true,
    }];
    let rules = UTM_PARAMS
        .iter()
        .map(|key| IrRule {
            id: format!("utm:{key}"),
            scope: IrUrlMatcher::AnyUrl,
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Exact {
                    name: (*key).to_string(),
                },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: source.mask(),
            provenances: provenance.clone(),
            priority: 0,
        })
        .collect();

    IrModule {
        ir_version: LIMI_IR_VERSION,
        source,
        upstream_version: "builtin".to_string(),
        groups: Vec::new(),
        rules,
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    }
}

/// Compiles Limi's built-in UTM Enhanced (`utm_*` prefix) rule into an `IrModule`.
pub fn utm_enhanced_module() -> IrModule {
    let source = IrSource::UtmEnhanced;
    let provenance = vec![IrRuleProvenance {
        source_bit: source.bit(),
        group_key: None,
        default_enabled: true,
    }];

    IrModule {
        ir_version: LIMI_IR_VERSION,
        source,
        upstream_version: "builtin".to_string(),
        groups: Vec::new(),
        rules: vec![IrRule {
            id: "utm_enhanced:utm_".to_string(),
            scope: IrUrlMatcher::AnyUrl,
            excludes: Vec::new(),
            action: IrAction::StripParam {
                matcher: IrParamMatcher::Prefix {
                    value: "utm_".to_string(),
                },
                value_pattern: None,
                target: IrParamTarget::Query,
            },
            source_mask: source.mask(),
            provenances: provenance,
            priority: 0,
        }],
        source_exemptions: Vec::new(),
        diagnostics: Vec::new(),
    }
}
