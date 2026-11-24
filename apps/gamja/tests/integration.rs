pub(crate) use gamja::daemon::native;

#[path = "integration/asymmetric_replication.rs"]
mod asymmetric_replication;
#[path = "integration/native_cli.rs"]
mod native_cli;
#[path = "integration/native_daemon_config.rs"]
mod native_daemon_config;
#[path = "integration/native_env.rs"]
mod native_env;
#[path = "integration/native_shared_approval.rs"]
mod native_shared_approval;
