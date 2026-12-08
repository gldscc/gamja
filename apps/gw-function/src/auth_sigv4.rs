use auth::sigv4::SigV4ErrorKind;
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
    transport: FrontDoorTransport,
) -> FunctionResult<()> {
    authorizer
        .authorize_session(
            session,
            SigV4AuthzInput {
                action: route.action.into(),
                resource_arn: route.resource_arn,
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
