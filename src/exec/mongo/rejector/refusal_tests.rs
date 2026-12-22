//! What the rejector tells the agent, and the stages it refuses anywhere.

use super::*;

/// Stages that answer with other sessions' queries or other databases'
/// names read no collection of the granted database, at the top or nested.
#[test]
fn server_state_stages_are_refused_wherever_they_stand() {
    for stage in [
        "$currentOp",
        "$planCacheStats",
        "$queryStats",
        "$listSessions",
        "$listLocalSessions",
        "$listCatalog",
        "$changeStream",
    ] {
        for command in [
            serde_json::json!({"aggregate": 1, "pipeline": [{stage: {}}], "cursor": {}}),
            serde_json::json!({"aggregate": "c", "cursor": {}, "pipeline": [
                {"$unionWith": {"coll": "d", "pipeline": [{stage: {}}]}}
            ]}),
        ] {
            let err = validate_command(&command.to_string()).expect_err(stage);
            assert!(
                matches!(err, RejectReason::RefusedStage { stage: named, .. } if named == stage),
                "{stage}: {err:?}"
            );
            assert!(!err.is_malformed());
        }
    }
}

/// Every refusal carries the next step: what the command takes, or what to
/// use instead.
#[test]
fn a_refusal_says_what_to_send_instead() {
    for (command, expected) in [
        ("SELECT * FROM users", r#"{"find":"users""#),
        (r#"{"findOne":"users"}"#, r#"`find` with "limit":1"#),
        (r#"{"mapReduce":"users"}"#, "`$group`"),
        (r#"{"dbStats":1}"#, "find, aggregate, count, distinct"),
        (r#"{"find":"users","query":{}}"#, "it takes filter, sort"),
        (
            r#"{"aggregate":"c","pipeline":[{"$out":"x"}]}"#,
            "read-only",
        ),
        (r#"{"find":1}"#, r#"{"find":"users"}"#),
        (
            r#"{"find":"c","filter":{"_id":{"$oid":"nope"}}}"#,
            "24 hex digits",
        ),
    ] {
        let message = validate_command(command).expect_err(command).to_string();
        assert!(message.contains(expected), "{command}: {message}");
    }
}

/// Valid JSON that BSON has no value for is the caller's argument error,
/// located, its value never quoted.
#[test]
fn a_malformed_extended_json_value_is_located_not_quoted() {
    for filter in [
        r#"{"_id":{"$oid":"secret"}}"#,
        r#"{"at":{"$date":"secret"}}"#,
        r#"{"n":{"$numberLong":"secret"}}"#,
        r#"{"n":9300000000000000000}"#,
        r#"{"_id":{"$oid":"65f0c0ffee0000000000abcd","secret":1}}"#,
    ] {
        let err =
            validate_command(&format!(r#"{{"find":"c","filter":{filter}}}"#)).expect_err(filter);
        assert!(
            matches!(err, RejectReason::NotExtendedJson { line: 1, .. }),
            "{filter}: {err:?}"
        );
        assert!(err.is_malformed());
        assert!(!err.to_string().contains("secret"), "{err}");
    }
}

#[test]
fn an_oversized_key_is_cut_in_the_echo() {
    let key = "x".repeat(500);
    for command in [
        format!(r#"{{"{key}":1}}"#),
        format!(r#"{{"count":"c","{key}":1}}"#),
    ] {
        let message = validate_command(&command).expect_err("refused").to_string();
        assert!(!message.contains(&"x".repeat(65)), "{message}");
    }
}
