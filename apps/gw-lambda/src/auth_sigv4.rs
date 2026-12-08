use auth::sigv4::SigV4ErrorKind;
use function::{
    LambdaError, LambdaResult,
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
) -> LambdaResult<()> {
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
            .ok_or_else(|| LambdaError::invalid("invalid S3 code resource ARN"))?;
        let owner_namespace = session
            .bucket_owner_namespace(bucket)
            .await
            .map_err(map_error)?;
        if owner_namespace.as_deref() != Some(session.namespace()) {
            return Err(LambdaError::AccessDenied(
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
    Ok(())
}

pub(crate) fn map_error(error: GatewaySigV4Error) -> LambdaError {
    match error {
        GatewaySigV4Error::InvalidHeader(message) => LambdaError::invalid(message),
        GatewaySigV4Error::SigV4(error) => match error.kind {
            SigV4ErrorKind::InvalidHeader => LambdaError::invalid(error.message),
            _ => LambdaError::AccessDenied(error.message),
        },
        GatewaySigV4Error::StaleSecuritySync => {
            LambdaError::AccessDenied("security state synchronization is stale".into())
        }
        GatewaySigV4Error::NoAuthority | GatewaySigV4Error::UnknownAccessKey => {
            LambdaError::AccessDenied("invalid or expired AWS access key".into())
        }
        GatewaySigV4Error::TokenExpired => {
            LambdaError::AccessDenied("security token expired".into())
        }
        GatewaySigV4Error::InvalidSecurityToken => {
            LambdaError::AccessDenied("invalid security token".into())
        }
        GatewaySigV4Error::Quarantined => {
            LambdaError::AccessDenied(contracts::QUARANTINED_MSG.into())
        }
        GatewaySigV4Error::AccessDenied(message) => LambdaError::AccessDenied(message),
        GatewaySigV4Error::Backend(message) => LambdaError::Service(message),
    }
}
