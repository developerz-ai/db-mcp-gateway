//! Fixtures for the target Mongo (`target-mongo`, :27018, or
//! `TARGET_MONGO_PORT` when set — the knob compose publishes it on). The dev
//! container's `app` user is the root user and authenticates against `admin`.

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Database, Password, Server, ServerKind, Tls};
use db_mcp_gateway::exec::{MongoAdapter, PoolSizing};
use mongodb::Client;
use mongodb::bson::doc;
use mongodb::options::{ClientOptions, Credential, ServerAddress};
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

pub const TARGET_HOST: &str = "localhost";
const DEFAULT_TARGET_PORT: u16 = 27018;
pub const TARGET_USER: &str = "app";
pub const TARGET_PASSWORD: &str = "app-dev-only";
pub const TARGET_DB: &str = "app";

/// The placeholder [`config_yaml`] swaps for [`target_port`]. Left
/// unreplaced it is not a valid port, so a forgotten call fails config parse.
pub const PORT_PLACEHOLDER: &str = "__MONGO_PORT__";

/// The target's port: `TARGET_MONGO_PORT`, else the dev stack's 27018.
pub fn target_port() -> u16 {
    super::env::compose_port("TARGET_MONGO_PORT", DEFAULT_TARGET_PORT)
}

/// A gateway config template with every [`PORT_PLACEHOLDER`] set to
/// [`target_port`].
pub fn config_yaml(template: &str) -> String {
    template.replace(PORT_PLACEHOLDER, &target_port().to_string())
}

/// A mongo server named `name`, holding [`database`].
pub fn server(name: &str) -> Server {
    Server {
        name: name.to_string(),
        kind: ServerKind::Mongo,
        description: String::new(),
        host: TARGET_HOST.to_string(),
        port: target_port(),
        tls: Tls::Insecure,
        tls_ca_file: None,
        kubernetes: None,
        pool: None,
        databases: vec![database()],
    }
}

pub fn database() -> Database {
    Database {
        name: TARGET_DB.to_string(),
        role: TARGET_USER.to_string(),
        password: Password::Literal(TARGET_PASSWORD.into()),
        description: String::new(),
        auth_database: Some("admin".to_string()),
        connect_name: None,
        pool: None,
        write_role: None,
        write_password: None,
    }
}

pub async fn adapter(server_name: &str) -> MongoAdapter {
    MongoAdapter::open(
        &server(server_name),
        &database(),
        PoolSizing::default(),
        DetachedTasks::new(),
    )
    .await
    .expect("target-mongo reachable; run `bin/dev up`")
}

/// Side-channel client for setup / teardown / inspection — bypasses the
/// rejector. NEVER a production path: it has root-equivalent access.
pub fn side_client() -> Client {
    let credential = Credential::builder()
        .username(TARGET_USER.to_string())
        .password(TARGET_PASSWORD.to_string())
        .source(Some("admin".to_string()))
        .build();
    let options = ClientOptions::builder()
        .hosts(vec![ServerAddress::Tcp {
            host: TARGET_HOST.to_string(),
            port: Some(target_port()),
        }])
        .credential(credential)
        .default_database(TARGET_DB.to_string())
        .build();
    Client::with_options(options).expect("side client builds")
}

/// The next whole message on a connection to or from Mongo, as sent: what a
/// proxy looks for in one may be split over two reads. Each starts with its
/// length, which counts itself. `None` when the connection has ended.
pub async fn wire_message(from: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut length = [0; 4];
    from.read_exact(&mut length).await.ok()?;
    let mut message = length.to_vec();
    message.resize(i32::from_le_bytes(length).try_into().ok()?, 0);
    from.read_exact(message.get_mut(4..)?).await.ok()?;
    Some(message)
}

/// Fresh collection name, so concurrent runs never share data.
pub fn unique_collection(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

/// Best-effort drop: a missing collection is not a test failure.
pub async fn drop_collection(client: &Client, collection: &str) {
    let _ = client
        .database(TARGET_DB)
        .run_command(doc! { "drop": collection })
        .await;
}
