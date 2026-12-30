//! The OpenAPI document's shapes agree with the code that reads or writes
//! them: request bodies, query parameters, rows, error codes, and the
//! refusals that never reach an admin handler.

#[path = "openapi_closed_tests.rs"]
mod closed;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::Query;
use axum::http::{Request, StatusCode, Uri};
use axum::response::IntoResponse;
use chrono::Utc;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use super::DOCUMENT;
use super::tests::keys;
use crate::auth::AuthError;
use crate::authz::ConstraintsPatch;
use crate::config::{Config, ConfigFile, Constraints};
use crate::transport::admin::audit_calls::AuditCallsQuery;
use crate::transport::admin::databases::{
    CreateDatabaseRequest, DatabaseResponse, UpdateDatabaseRequest,
};
use crate::transport::admin::error::AdminError;
use crate::transport::admin::explain::ExplainRequest;
use crate::transport::admin::grants::{
    BatchRequest, CreateGrantRequest, GrantResponse, ListGrantsQuery, UpdateGrantRequest,
};
use crate::transport::admin::page_query::PageQuery;
use crate::transport::admin::permissions_diff::{DocGrant, DocumentConstraints, SubjectDoc};
use crate::transport::admin::permissions_doc::DiffRequest;
use crate::transport::admin::users::{CreateUserRequest, UpdateUserRequest, UserResponse};
use crate::transport::app_state::offline_for_tests;

fn document() -> Value {
    serde_json::from_str(DOCUMENT).expect("openapi.json is JSON")
}

fn schema(name: &str) -> Value {
    document()["components"]["schemas"][name].clone()
}

/// The names serde lists when it refuses an unknown field: every field the
/// type reads. Fails for a type that lets unknown fields through.
fn listed_in(refusal: &str) -> BTreeSet<String> {
    let (_, expected) = refusal
        .split_once(", expected ")
        .unwrap_or_else(|| panic!("accepts unknown fields: {refusal}"));
    let names = expected.split('`').skip(1).step_by(2);
    names.map(str::to_string).collect()
}

fn body_fields<T: DeserializeOwned>() -> BTreeSet<String> {
    let refused = serde_json::from_value::<T>(json!({ "no-such-field": 0 }));
    listed_in(&refused.err().expect("an unknown field").to_string())
}

fn query_fields<T: DeserializeOwned>() -> BTreeSet<String> {
    let uri = Uri::from_static("/?no-such-field=0");
    let refused = Query::<T>::try_from_uri(&uri);
    listed_in(&refused.err().expect("an unknown field").body_text())
}

/// Both ways at once: a field the document leaves out, and one the handler
/// refuses or ignores.
#[test]
fn every_request_body_reads_exactly_the_documented_fields() {
    for (name, read) in [
        ("CreateUser", body_fields::<CreateUserRequest>()),
        ("UpdateUser", body_fields::<UpdateUserRequest>()),
        ("CreateDatabase", body_fields::<CreateDatabaseRequest>()),
        ("UpdateDatabase", body_fields::<UpdateDatabaseRequest>()),
        ("CreateGrant", body_fields::<CreateGrantRequest>()),
        ("UpdateGrant", body_fields::<UpdateGrantRequest>()),
        ("BatchRequest", body_fields::<BatchRequest>()),
        ("ExplainRequest", body_fields::<ExplainRequest>()),
        ("PermissionsDocument", body_fields::<DiffRequest>()),
        ("DocumentGrant", body_fields::<DocGrant>()),
        ("DocumentConstraints", body_fields::<DocumentConstraints>()),
        ("Subject", body_fields::<SubjectDoc>()),
        ("Constraints", body_fields::<Constraints>()),
        ("ConstraintsPatch", body_fields::<ConstraintsPatch>()),
    ] {
        assert_eq!(read, keys(&schema(name)["properties"]), "{name}");
        assert_eq!(schema(name)["additionalProperties"], false, "{name}");
    }
    let patch = &schema("UpdateGrant")["properties"]["constraints"];
    assert_eq!(patch["$ref"], "#/components/schemas/ConstraintsPatch");
}

/// An explanation names the actions its request takes, and the grants behind it
/// are listed with the same ones.
#[test]
fn an_explanation_is_documented_with_the_actions_of_its_request() {
    let actions = |name: &str| schema(name)["properties"]["action"]["enum"].clone();
    let asked = actions("ExplainRequest");
    assert_eq!(actions("Explanation"), asked);
    assert_eq!(actions("DocumentGrant"), asked);
}

#[test]
fn every_list_reads_exactly_the_documented_query_parameters() {
    let document = document();
    let page = || BTreeSet::from(PageQuery::KEYS.map(str::to_string));
    for (path, read) in [
        ("/admin/v1/users", page()),
        ("/admin/v1/databases", page()),
        ("/admin/v1/grants", query_fields::<ListGrantsQuery>()),
        ("/admin/v1/audit/calls", query_fields::<AuditCallsQuery>()),
    ] {
        let parameters = document["paths"][path]["get"]["parameters"]
            .as_array()
            .expect("parameters");
        let documented: BTreeSet<String> = parameters
            .iter()
            .filter_map(|parameter| parameter["name"].as_str())
            .map(str::to_string)
            .collect();
        assert_eq!(read, documented, "{path}");
    }
}

#[test]
fn every_row_is_answered_with_exactly_the_documented_fields() {
    fn fields(row: impl Serialize) -> BTreeSet<String> {
        keys(&serde_json::to_value(row).expect("serialises"))
    }
    let (id, now) = (Uuid::nil(), Utc::now());
    let user = UserResponse {
        id,
        user_sub: String::new(),
        user_email: String::new(),
        groups: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    let database = DatabaseResponse {
        id,
        server: String::new(),
        db_name: String::new(),
        db_type: String::new(),
        created_at: now,
        updated_at: now,
    };
    let grant = GrantResponse {
        id,
        user_id: id,
        database_id: Some(id),
        server: Some(String::new()),
        db_name_wildcard: false,
        action: String::new(),
        constraints: Value::Null,
        expires_at: Some(now),
        expired: false,
        created_at: now,
        updated_at: now,
    };
    for (name, answered) in [
        ("User", fields(user)),
        ("Database", fields(database)),
        ("Grant", fields(grant)),
    ] {
        assert_eq!(answered, keys(&schema(name)["properties"]), "{name}");
    }
}

/// What `GET` answers can be sent back whole to change it.
#[test]
fn every_patch_body_takes_every_field_of_the_row() {
    for (patch, row) in [
        ("UpdateUser", "User"),
        ("UpdateDatabase", "Database"),
        ("UpdateGrant", "Grant"),
    ] {
        let (patch, row) = (&schema(patch)["properties"], &schema(row)["properties"]);
        assert!(keys(row).is_subset(&keys(patch)), "{patch}");
    }
    // Of a grant's target one is stored as null, and can be sent as that.
    for name in ["server", "database_id"] {
        let kind = &schema("UpdateGrant")["properties"][name]["type"];
        assert_eq!(kind, &json!(["string", "null"]), "{name}");
    }
}

async fn json_body(response: axum::response::Response) -> Value {
    let body = to_bytes(response.into_body(), 4096).await.expect("body");
    serde_json::from_slice(&body).expect("json")
}

#[tokio::test]
async fn every_admin_error_code_is_documented() {
    let mut codes = BTreeSet::new();
    for error in [
        AdminError::forbidden(),
        AdminError::unauthorized(),
        AdminError::session_too_old(),
        AdminError::not_found(),
        AdminError::invalid(""),
        AdminError::payload_too_large(),
        AdminError::conflict(""),
        AdminError::audit_unavailable(),
        AdminError::timeout(),
        AdminError::internal(),
    ] {
        let body = json_body(error.into_response()).await;
        codes.insert(body["error"]["code"].as_str().expect("code").to_string());
    }
    let documented = &schema("Error")["properties"]["error"]["properties"]["code"]["enum"];
    let documented: BTreeSet<String> =
        serde_json::from_value(documented.clone()).expect("a list of codes");
    assert_eq!(codes, documented);
}

/// A caller without a session never reaches an admin handler, so its `401` is
/// the bearer check's: another shape than `Error`, documented as such, and as
/// little to be cached as any admin answer.
#[tokio::test]
async fn the_401_in_front_of_the_admin_api_is_the_documented_refusal() {
    let state = offline_for_tests();
    let config = ConfigFile::from_yaml_str("admin:\n  enabled: true\n  group: admins\n");
    state.mcp.config.store(Arc::new(config.expect("config")));
    let app = crate::transport::router(&Config::default(), state).expect("router");
    let request = Request::get("/admin/v1/users").body(Body::empty());
    let response = app
        .oneshot(request.expect("request"))
        .await
        .expect("infallible");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_refusal(&json_body(response).await);
}

/// So is its `500`, for a state DB that answers and refuses the statement.
#[tokio::test]
async fn the_500_in_front_of_the_admin_api_is_documented_too() {
    let refused = AuthError::State(sqlx::Error::RowNotFound).into_response();
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_refusal(&json_body(refused).await);

    let document = document();
    let internal = &document["components"]["responses"]["Internal"]["content"];
    let either = ["Error", "Refusal"].map(|name| format!("#/components/schemas/{name}"));
    let either = either.map(|name| json!({ "$ref": name }));
    assert_eq!(
        internal["application/json"]["schema"]["anyOf"],
        json!(either)
    );
    let paths = document["paths"].as_object().expect("paths").values();
    for operation in paths.flat_map(|path| path.as_object().expect("operations").values()) {
        let answer = &operation["responses"]["500"]["$ref"];
        assert_eq!(answer, "#/components/responses/Internal", "{operation}");
    }
}

fn assert_refusal(body: &Value) {
    let documented = &schema("Refusal")["properties"];
    assert!(keys(body).is_subset(&keys(documented)), "{body}");
    let error = &documented["error"]["properties"];
    assert!(keys(&body["error"]).is_subset(&keys(error)), "{body}");
    let categories = error["category"]["enum"].as_array().expect("categories");
    assert!(categories.contains(&body["error"]["category"]), "{body}");
}
