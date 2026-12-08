use super::{AttributeType, EnsurePlatformTableSpec, PlatformService, spec};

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

/// Complete ordered set of `_gamja.function.*` platform table specifications.
pub fn function_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        function_functions_spec(),
        function_versions_spec(),
        function_aliases_spec(),
        function_event_invoke_configs_spec(),
    ]
}
