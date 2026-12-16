//! `mint_kube_token`: a token for one listed service account, for at most 15
//! minutes. It ends by itself; the gateway keeps no trace of its value.

use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::ClusterError;
use crate::exec::k8s::token::issue_token;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{OutcomeCode, reject_arguments};

use super::call::{Answer, Call, audited, header};
use super::failure::refused;

const TOOL: &str = crate::mcp::protocol::MINT_KUBE_TOKEN_TOOL;
/// The API server issues no token below ten minutes.
pub(crate) const MIN_TTL_SECS: u32 = 600;
pub(crate) const MAX_TTL_SECS: u32 = 900;
/// How far the cluster's clock may be ahead of the gateway's.
const CLOCK_SKEW_SECS: u32 = 60;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    service_account: String,
    #[serde(default)]
    ttl_seconds: Option<u32>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let ttl_secs = args.ttl_seconds.unwrap_or(MIN_TTL_SECS);
    let what = format!(
        "mint kube_token subject={} scope={} ttl_seconds={ttl_secs}",
        args.service_account, args.namespace
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args, ttl_secs)).await
}

async fn compute(call: Call<'_>, args: &Arguments, ttl_secs: u32) -> Answer {
    let (namespace, account) = (&args.namespace, &args.service_account);
    let cluster = call.mint(&args.server, namespace)?;
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl_secs) {
        return Err(call.invalid("`ttl_seconds` must be from 600 to 900"));
    }
    if !cluster.target.allows_token_for(namespace, account) {
        return Err(refused(
            OutcomeCode::Forbidden,
            "this service account is not in the server's `mint_service_accounts` list",
            "the operator adds it to the gateway config",
        ));
    }
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let latest = Utc::now() + chrono::Duration::seconds((MAX_TTL_SECS + CLOCK_SKEW_SECS).into());
    let issued = issue_token(&client, namespace, account, ttl_secs)
        .await
        .map_err(|err| call.failed_write(err))?;
    let expires_at: DateTime<Utc> = issued
        .expires_at
        .parse()
        .map_err(|_| call.failed_write(ClusterError::Malformed))?;
    if expires_at > latest {
        return Err(call.unsafe_operation(
            "the cluster issued a token that lives longer than 900 seconds, so it was not handed \
             out",
        ));
    }
    // The one place the value leaves: the answer to the caller that asked.
    let payload = json!({
        "token": issued.token.expose_secret(),
        "service_account": format!("{namespace}/{account}"),
        "expires_at": issued.expires_at,
    });
    Ok(call.changed(&payload, false))
}
