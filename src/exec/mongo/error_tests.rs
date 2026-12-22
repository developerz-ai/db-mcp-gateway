//! The server's error, as the agent and the audit row see it.

use super::*;

#[test]
fn a_parse_error_names_the_callers_key_never_a_value() {
    let command = r#"{"aggregate":"orders","pipeline":[{"$match":{"email":"alice@example.com"}},{"$project":{"x":{"$fooo":"$email"}}}],"cursor":{}}"#;
    let r = command_rejection(
        168,
        "Invalid $project :: caused by :: Unrecognized expression '$fooo'",
        command,
    );
    assert_eq!(r.sqlstate(), "168");
    assert_eq!(r.message(), "unrecognized expression operator: $fooo");

    let r = command_rejection(
        2,
        "unknown operator: $eqq in alice@example.com",
        r#"{"find":"u","filter":{"email":{"$eqq":"alice@example.com"}}}"#,
    );
    assert_eq!(r.message(), "bad value in the command: $eqq");
}

#[test]
fn a_run_time_error_names_nothing() {
    // The document's value is spelled as a key in the command too.
    let command = r#"{"aggregate":"u","pipeline":[{"$project":{"abc":{"$toInt":"$v"}}}]}"#;
    let r = command_rejection(241, "Failed to parse number 'abc' in $convert", command);
    assert_eq!(r.message(), "value conversion failed");
    let r = command_rejection(99_999, "something about abc", command);
    assert_eq!(r.message(), UNKNOWN);
    assert_eq!(r.sqlstate(), "99999");
}

#[test]
fn no_key_in_the_message_names_nothing() {
    let r = command_rejection(9, "BSON field 'x' is missing", r#"{"find":"u"}"#);
    assert_eq!(r.message(), "the command could not be parsed");
}

#[test]
fn an_unknown_operator_comes_with_the_ones_spelled_like_it() {
    let r = command_rejection(
        40324,
        "Unrecognized pipeline stage name: '$macth'",
        r#"{"aggregate":"u","pipeline":[{"$macth":{}}],"cursor":{}}"#,
    );
    assert_eq!(r.message(), "unrecognized pipeline stage: $macth");
    assert_eq!(r.near_misses().first().map(String::as_str), Some("$match"));
    // Known, but used wrongly: nothing to respell.
    let r = command_rejection(
        2,
        "$in needs an array",
        r#"{"find":"u","filter":{"a":{"$in":1}}}"#,
    );
    assert_eq!(r.message(), "bad value in the command: $in");
    assert!(r.near_misses().is_empty());
}

#[test]
fn the_command_parsers_own_message_names_its_field() {
    for (code, errmsg, command, want) in [
        (
            14,
            "BSON field 'FindCommandRequest.limit' is the wrong type 'string', expected types '[long, int, decimal, double']",
            r#"{"find":"u","limit":"x"}"#,
            "type mismatch: limit",
        ),
        (
            40414,
            "BSON field 'aggregate.pipeline' is missing but a required field",
            r#"{"aggregate":"u"}"#,
            "a required field is missing: pipeline",
        ),
        // Not a field of the command: a document's, or a value.
        (
            14,
            "BSON field 'alice' is the wrong type 'string'",
            r#"{"find":"u","filter":{"name":"alice"}}"#,
            "type mismatch",
        ),
    ] {
        assert_eq!(command_rejection(code, errmsg, command).message(), want);
    }
}

async fn classified(code: i32) -> ExecError {
    use crate::audit::drain::DetachedTasks;
    use crate::config::ConfigFile;
    use crate::exec::PoolSizing;

    let config = ConfigFile::from_yaml_str(
        "servers:\n  - name: m\n    kind: mongo\n    host: h\n    port: 1\n    tls: insecure\n    databases:\n      - { name: d, role: ro, password: p }\npermissions: []\n",
    )
    .expect("test yaml");
    let server = &config.servers[0];
    // Lazy: nothing connects.
    let adapter = MongoAdapter::open(
        server,
        &server.databases[0],
        PoolSizing::default(),
        DetachedTasks::new(),
    )
    .await
    .expect("client builds");
    let reply = serde_json::json!({ "code": code, "codeName": "x", "errmsg": "secret-host:1" });
    let reply = serde_json::from_value(reply).expect("a command error");
    adapter.classify(
        MongoError::from(ErrorKind::Command(reply)),
        r#"{"find":"u"}"#,
    )
}

/// An election or a shutdown is not the command's fault: told
/// `syntax_error`, an agent rewrites a query that was right.
#[tokio::test]
async fn replies_about_the_servers_state_are_unavailable() {
    // What the driver itself repeats a read after (`RETRYABLE_READ_CODES`),
    // then what a cursor answers that went between two batches.
    for code in [
        11600, 11602, 10107, 13435, 13436, 189, 91, 7, 6, 89, 9001, 134, 262, 43, 136, 175,
    ] {
        let mapped = classified(code).await;
        assert!(
            matches!(mapped, ExecError::Unavailable),
            "{code}: {mapped:?}"
        );
    }
    assert!(matches!(classified(11601).await, ExecError::Cancelled));
    assert!(matches!(classified(50).await, ExecError::Timeout));
    assert!(matches!(classified(9).await, ExecError::Rejected(_)));
}
