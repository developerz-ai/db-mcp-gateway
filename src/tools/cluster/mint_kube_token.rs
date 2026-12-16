//! `mint_kube_token`: a token for one listed service account, for at most an
//! hour, bound to a Secret made for it so it can be ended sooner.

use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::token::{CLOCK_SKEW, issue_token};
use crate::exec::k8s::{ClusterClient, ClusterError};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{OutcomeCode, reject_arguments};

use super::call::{Answer, Call, audited, header};
use super::failure::refused;
use super::minting::{Request, describe, expiry, stamp, ttl};

const TOOL: &str = crate::mcp::protocol::MINT_KUBE_TOKEN_TOOL;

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
    let ttl_secs = ttl(args.ttl_seconds);
    let expires_at = expiry(ttl_secs.unwrap_or_default());
    let what = describe(&args.service_account, &args.namespace, expires_at);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| async move {
        let (cluster, run_id) = call.mint(&args.server, &args.namespace)?;
        let ttl_secs = ttl_secs.map_err(|message| call.invalid(message))?;
        if !cluster
            .target
            .allows_token_for(&args.namespace, &args.service_account)
        {
            return Err(refused(
                OutcomeCode::Forbidden,
                "this service account is not in the server's `mint_service_accounts` list",
                "the operator adds it to the gateway config",
            ));
        }
        let client = call.open(&cluster, Access::ReadWrite).await?;
        let request = Request {
            run_id,
            server: &args.server,
            namespace: &args.namespace,
            service_account: &args.service_account,
            target: client.target(),
            expires_at,
        };
        mint(&call, &client, request, ttl_secs).await
    })
    .await
}

async fn mint(
    call: &Call<'_>,
    client: &ClusterClient,
    request: Request<'_>,
    ttl_secs: u32,
) -> Answer {
    let (namespace, account) = (request.namespace, request.service_account);
    let latest = request.expires_at + CLOCK_SKEW;
    let mint = call.record(request).await?;
    let issued = match issue_token(client, namespace, account, &mint.handle, ttl_secs).await {
        Ok(issued) => issued,
        Err(err) => {
            let answered = !matches!(err, ClusterError::Timeout | ClusterError::Interrupted);
            let refusal = call.failed_write(err);
            return Err(call.withdraw(&mint, refusal, answered).await);
        }
    };
    if issued.expires_at > latest {
        let why = "the cluster issued a token that outlives the request, so it was not handed out";
        return Err(call.withdraw(&mint, call.unsafe_operation(why), true).await);
    }
    call.confirm(&mint).await?;
    // The one place the value leaves: the answer to the caller that asked.
    let payload = json!({
        "token": issued.token.expose_secret(),
        "service_account": format!("{namespace}/{account}"),
        "expires_at": stamp(issued.expires_at),
        "ends_with": "release_mints",
    });
    Ok(call.changed(&payload, false))
}
