pub(super) const GATEWAY_S3_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayS3RpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayS3ObjectScopes",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": [
        "arn:gamja:object-scope:::user",
        "arn:gamja:object-scope:::tenant:s3-parts"
      ]
    },
    {
      "Sid": "GatewayS3BucketCatalog",
      "Effect": "Allow",
      "Action": ["peer:CatalogCreate", "peer:CatalogDelete"],
      "Resource": "arn:gamja:catalog:::bucket"
    },
    {
      "Sid": "GatewayS3StateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::s3-state",
        "arn:gamja:state:::identity",
        "arn:gamja:state:::__gamja_auto_rag",
        "arn:gamja:state:::authz-resource"
      ]
    },
    {
      "Sid": "GatewayS3StateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz"
      ]
    },
    {
      "Sid": "GatewayS3PlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": [
        "arn:gamja:platform-table:::service/s3/*",
        "arn:gamja:platform-table:::service/autorag/_gamja.autorag.outbox"
      ]
    },
    {
      "Sid": "GatewayS3PlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_NFS_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayNfsRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayNfsStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": "arn:gamja:state:::nfs-?*"
    },
    {
      "Sid": "GatewayNfsStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::__gamja_projection",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    },
    {
      "Sid": "GatewayNfsPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/nfs/*"
    },
    {
      "Sid": "GatewayNfsPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_TABLE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayTableRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayTableStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::identity",
        "arn:gamja:state:::__gamja_table_branch"
      ]
    },
    {
      "Sid": "GatewayTableStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    },
    {
      "Sid": "GatewayTablePlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_REGISTRY_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayRegistryRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayRegistryObjectScope",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": "arn:gamja:object-scope:::protocol:registry"
    },
    {
      "Sid": "GatewayRegistryStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::registry",
        "arn:gamja:state:::identity"
      ]
    },
    {
      "Sid": "GatewayRegistryStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    },
    {
      "Sid": "GatewayRegistryPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/registry/*"
    },
    {
      "Sid": "GatewayRegistryPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_WEBDAV_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayWebdavRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayWebdavStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::webdav-locks",
        "arn:gamja:state:::identity"
      ]
    },
    {
      "Sid": "GatewayWebdavStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    },
    {
      "Sid": "GatewayWebdavPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/webdav/*"
    },
    {
      "Sid": "GatewayWebdavPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_SQS_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewaySqsRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure"
      ]
    },
    {
      "Sid": "GatewaySqsPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/sqs/*"
    },
    {
      "Sid": "GatewaySqsPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_RDB_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayRdbRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure"
      ]
    },
    {
      "Sid": "GatewayRdbPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/rdb/*"
    },
    {
      "Sid": "GatewayRdbPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;
