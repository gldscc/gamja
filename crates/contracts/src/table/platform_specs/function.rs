use super::{
    AttributeType, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeySchema, PlatformService,
    Projection, key_attr, spec,
};

pub const ESM_BY_POLL_STATE_INDEX: &str = "by_poll_state";

pub fn function_functions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.functions",
        ("namespace", AttributeType::String),
        Some(("function_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_versions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.versions",
        ("function_key", AttributeType::String),
        Some(("version", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_aliases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.aliases",
        ("function_key", AttributeType::String),
        Some(("alias_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_event_invoke_configs_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.event_invoke_configs",
        ("function_key", AttributeType::String),
        Some(("qualifier", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_event_source_mappings_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.event_source_mappings",
        ("namespace", AttributeType::String),
        Some(("uuid", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: ESM_BY_POLL_STATE_INDEX.to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("poll_state", AttributeType::String),
                sort_key: Some(key_attr("uuid", AttributeType::String)),
            },
            projection: Projection::All,
        }],
        None,
    )
}

pub fn function_event_source_mapping_claims_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.event_source_mapping_claims",
        ("namespace", AttributeType::String),
        Some(("pair_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn function_policies_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Function,
        "_gamja.function.policies",
        ("function_key", AttributeType::String),
        Some(("qualifier", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.function.*` platform table specifications.
pub fn function_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        function_functions_spec(),
        function_versions_spec(),
        function_aliases_spec(),
        function_event_invoke_configs_spec(),
        function_event_source_mappings_spec(),
        function_event_source_mapping_claims_spec(),
        function_policies_spec(),
    ]
}
