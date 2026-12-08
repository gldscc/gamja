use super::{AttributeType, EnsurePlatformTableSpec, PlatformService, spec};

pub fn lambda_functions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Lambda,
        "_gamja.lambda.functions",
        ("namespace", AttributeType::String),
        Some(("function_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn lambda_versions_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Lambda,
        "_gamja.lambda.versions",
        ("function_key", AttributeType::String),
        Some(("version", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn lambda_aliases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Lambda,
        "_gamja.lambda.aliases",
        ("function_key", AttributeType::String),
        Some(("alias_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn lambda_event_invoke_configs_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Lambda,
        "_gamja.lambda.event_invoke_configs",
        ("function_key", AttributeType::String),
        Some(("qualifier", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.lambda.*` platform table specifications.
pub fn lambda_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        lambda_functions_spec(),
        lambda_versions_spec(),
        lambda_aliases_spec(),
        lambda_event_invoke_configs_spec(),
    ]
}
