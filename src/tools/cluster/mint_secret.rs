//! `mint_secret`: a random value written straight into a Secret. The answer
//! names it and gives a fingerprint of what the cluster says it stored, which
//! must be the value minted; nobody, the caller included, sees the value. A key that exists is never replaced: that would be a rotation, and
//! whoever still uses the old value would break.

use base64::Engine;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::exec::Access;
use crate::exec::k8s::name::{is_data_key, is_subdomain};
use crate::exec::k8s::resource::object_path;
use crate::exec::k8s::{ClusterError, Write};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{OutcomeCode, WriteState, reject_arguments};

use super::call::{Answer, Call, audited, header};
use super::failure::{refused, with_state};

const TOOL: &str = crate::mcp::protocol::MINT_SECRET_TOOL;
/// Hex digits of the value's SHA-256 shown. The value holds 256 random bits,
/// so no prefix of its digest helps to find it.
const FINGERPRINT_HEX: usize = 16;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    secret: String,
    key: String,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let what = format!(
        "mint secret subject={}/{} scope={} expires=never",
        args.secret, args.key, args.namespace
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.mint(&args.server, &args.namespace)?;
    call.check_namespace(Some(&args.namespace))?;
    if !is_subdomain(&args.secret) {
        return Err(call.invalid("`secret` takes the name of one Secret, e.g. \"db-password\""));
    }
    if !is_data_key(&args.key) {
        return Err(call.invalid("`key` must match ^[A-Za-z0-9._-]+$"));
    }
    let path = |name| {
        object_path("v1", Some(&args.namespace), "secrets", name).map_err(|err| call.unsent(err))
    };
    let (secret_path, secrets_path) = (path(Some(args.secret.as_str()))?, path(None)?);
    let Some(value) = random_value() else {
        return Err(refused(
            OutcomeCode::Internal,
            "no random source",
            "report the request_id to the operator",
        ));
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode(value.expose_secret());
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let created = match client.get(&secret_path).await {
        Err(ClusterError::NotFound) => {
            // A Secret that appears meanwhile makes this a conflict.
            let secret = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": args.secret },
                "type": "Opaque",
                "data": { args.key.as_str(): encoded },
            });
            client
                .write(Write::Create, &secrets_path, &secret, false)
                .await
        }
        Err(err) => return Err(call.unsent(err)),
        Ok(existing) => {
            if existing["type"] != "Opaque" {
                return Err(call.unsafe_operation(
                    "only an Opaque Secret takes a minted key; other types are written by their \
                     own controllers",
                ));
            }
            let data = existing["data"].as_object();
            // A key without a value is somebody's key all the same.
            if data.is_some_and(|data| data.contains_key(&args.key)) {
                let mut outcome = refused(
                    OutcomeCode::Conflict,
                    "this key already holds a value; replacing it is a rotation, which this tool \
                     never does",
                    "use the existing value, or mint under a new key",
                );
                with_state(&mut outcome, WriteState::NotApplied);
                return Err(outcome);
            }
            // The version ties the write to the Secret just judged, so a key
            // added meanwhile is a conflict and never overwritten.
            let patch = json!({
                "metadata": { "resourceVersion": existing["metadata"]["resourceVersion"] },
                "data": { args.key.as_str(): encoded },
            });
            client
                .write(Write::MergePatch, &secret_path, &patch, false)
                .await
        }
    };
    let stored = created.map_err(|err| call.failed_write(err))?;
    // An admission webhook may rewrite what is written: the answer says what
    // was stored, and the caller is told only whether it is the value minted.
    let minted = fingerprint(value.expose_secret());
    if stored_fingerprint(&stored, &args.key).as_ref() != Some(&minted) {
        let mut outcome = refused(
            OutcomeCode::Conflict,
            "the Secret was written, but the key it holds now is not the value minted (an \
             admission webhook may have changed it); its fingerprint would not match",
            "ask the operator which admission policy rewrites Secrets, then mint under a new key",
        );
        with_state(&mut outcome, WriteState::Applied);
        return Err(outcome);
    }
    let payload = json!({
        "secret": args.secret,
        "namespace": args.namespace,
        "key": args.key,
        "fingerprint": minted,
    });
    Ok(call.changed(&payload, false))
}

/// 32 random bytes as 64 hex characters: ASCII, with nothing to escape in a
/// URL, a shell or YAML. `None` without a random source.
fn random_value() -> Option<SecretString> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).ok()?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Some(SecretString::from(hex))
}

/// The fingerprint of what `secret` holds under `key`; `None` when it holds
/// nothing readable there.
fn stored_fingerprint(secret: &Value, key: &str) -> Option<String> {
    let encoded = secret["data"][key].as_str()?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let bytes = zeroize::Zeroizing::new(bytes);
    Some(fingerprint_bytes(&bytes))
}

fn fingerprint(value: &str) -> String {
    fingerprint_bytes(value.as_bytes())
}

fn fingerprint_bytes(value: &[u8]) -> String {
    let digest: String = Sha256::digest(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{}", &digest[..FINGERPRINT_HEX])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_fresh_hex_and_never_printed() {
        let (a, b) = (random_value().unwrap(), random_value().unwrap());
        assert_ne!(a.expose_secret(), b.expose_secret());
        assert_eq!(a.expose_secret().len(), 64);
        assert!(a.expose_secret().bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(!format!("{a:?}").contains(a.expose_secret()));
    }

    #[test]
    fn a_fingerprint_is_the_head_of_the_digest() {
        assert_eq!(fingerprint("abc"), "sha256:ba7816bf8f01cfea");
    }

    #[test]
    fn the_stored_key_is_fingerprinted_as_stored() {
        let secret = json!({ "data": { "k": "YWJj", "odd": "!!" } });
        assert_eq!(
            stored_fingerprint(&secret, "k").as_deref(),
            Some("sha256:ba7816bf8f01cfea")
        );
        assert_eq!(stored_fingerprint(&secret, "odd"), None);
        assert_eq!(stored_fingerprint(&secret, "absent"), None);
    }
}
