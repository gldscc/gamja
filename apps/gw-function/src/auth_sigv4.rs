use auth::{authz::VerifiedServiceInvocation, sigv4::SigV4ErrorKind};
use function::{
    FunctionError, FunctionResult,
    aws::router::{
        LAMBDA_SERVICE_PRINCIPAL, PASS_ROLE_ACTION, RouteAuthorization, S3_GET_OBJECT_ACTION,
    },
};
use gateway_kit::{
    security::FrontDoorTransport,
    sigv4::{GatewaySigV4Authorizer, GatewaySigV4Error, SigV4AuthzInput, VerifiedSigV4Session},
};

pub(crate) async fn authorize(
    authorizer: &GatewaySigV4Authorizer,
    session: &VerifiedSigV4Session,
    route: RouteAuthorization,
    resource_policy_json: Option<String>,
    transport: FrontDoorTransport,
) -> FunctionResult<()> {
    let resource_policy_namespace = resource_policy_json
        .as_ref()
        .map(|_| session.namespace().to_owned());
    authorizer
        .authorize_session(
            session,
            SigV4AuthzInput {
                action: route.action.into(),
                resource_arn: route.resource_arn,
                resource_policy_json,
                resource_policy_namespace,
                transport,
                deny_message: "caller policy denies requested Lambda operation",
                ..Default::default()
            },
        )
        .await
        .map_err(map_error)?;

    if let Some(role) = route.pass_role_arn {
        authorizer
            .authorize_session(
                session,
                SigV4AuthzInput {
                    action: PASS_ROLE_ACTION.into(),
                    resource_arn: role,
                    passed_to_service: Some(LAMBDA_SERVICE_PRINCIPAL.into()),
                    transport,
                    deny_message: "caller policy denies passing this role to Lambda",
                    ..Default::default()
                },
            )
            .await
            .map_err(map_error)?;
    }

    if let Some(s3_arn) = route.s3_code_arn {
        let bucket = s3_arn
            .strip_prefix("arn:aws:s3:::")
            .and_then(|rest| rest.split_once('/').map(|(b, _)| b))
            .ok_or_else(|| FunctionError::invalid("invalid S3 code resource ARN"))?;
        let owner_namespace = session
            .bucket_owner_namespace(bucket)
            .await
            .map_err(map_error)?;
        if owner_namespace.as_deref() != Some(session.namespace()) {
            return Err(FunctionError::AccessDenied(
                "cross-namespace S3 bucket access is not allowed".into(),
            ));
        }
        authorizer
            .authorize_session(
                session,
                SigV4AuthzInput {
                    action: S3_GET_OBJECT_ACTION.into(),
                    resource_arn: s3_arn,
                    transport,
                    deny_message: "caller policy denies reading function code from S3",
                    ..Default::default()
                },
            )
            .await
            .map_err(map_error)?;
    }

    if let Some(target_fn_arn) = route.target_function_arn {
        authorizer
            .authorize_session(
                session,
                SigV4AuthzInput {
                    action: route.action.into(),
                    resource_arn: target_fn_arn,
                    transport,
                    deny_message: "caller policy denies retargeting event source mapping to this function",
                    ..Default::default()
                },
            )
            .await
            .map_err(map_error)?;
    }
    Ok(())
}

pub(crate) async fn authorize_service(
    authorizer: &GatewaySigV4Authorizer,
    verified: &VerifiedServiceInvocation,
    route: RouteAuthorization,
    resource_policy_json: Option<String>,
    transport: FrontDoorTransport,
) -> FunctionResult<()> {
    if resource_policy_json.is_none() {
        return Err(FunctionError::AccessDenied(
            "function resource policy denies service invocation".into(),
        ));
    }
    authorizer
        .authorize_principal(
            verified.principal.clone(),
            SigV4AuthzInput {
                action: route.action.into(),
                resource_arn: route.resource_arn,
                source_arn: Some(verified.claims.source_arn.clone()),
                source_account: Some(verified.claims.source_account.clone()),
                resource_policy_json,
                resource_policy_namespace: Some(verified.claims.source_account.clone()),
                transport,
                deny_message: "function resource policy denies service invocation",
                ..Default::default()
            },
        )
        .await
        .map_err(map_error)
}

pub(crate) fn map_error(error: GatewaySigV4Error) -> FunctionError {
    match error {
        GatewaySigV4Error::InvalidHeader(message) => FunctionError::invalid(message),
        GatewaySigV4Error::SigV4(error) => match error.kind {
            SigV4ErrorKind::InvalidHeader => FunctionError::invalid(error.message),
            _ => FunctionError::AccessDenied(error.message),
        },
        GatewaySigV4Error::StaleSecuritySync => {
            FunctionError::AccessDenied("security state synchronization is stale".into())
        }
        GatewaySigV4Error::NoAuthority | GatewaySigV4Error::UnknownAccessKey => {
            FunctionError::AccessDenied("invalid or expired AWS access key".into())
        }
        GatewaySigV4Error::TokenExpired => {
            FunctionError::AccessDenied("security token expired".into())
        }
        GatewaySigV4Error::InvalidSecurityToken => {
            FunctionError::AccessDenied("invalid security token".into())
        }
        GatewaySigV4Error::Quarantined => {
            FunctionError::AccessDenied(contracts::QUARANTINED_MSG.into())
        }
        GatewaySigV4Error::AccessDenied(message) => FunctionError::AccessDenied(message),
        GatewaySigV4Error::Backend(message) => FunctionError::Service(message),
    }
}
