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

/// Extended JSON has four ways to write the 1 of an `aggregate` that reads no
/// collection. Nothing else that is not a string stands for a collection.
#[test]
fn an_aggregate_of_no_collection_is_the_number_one_however_it_is_spelled() {
    let aggregate = |target: &str| {
        validate_command(&format!(
            r#"{{"aggregate":{target},"pipeline":[{{"$documents":[{{"a":1}}]}}],"cursor":{{}}}}"#
        ))
    };
    for one in [
        "1",
        r#"{"$numberInt":"1"}"#,
        r#"{"$numberLong":"1"}"#,
        r#"{"$numberDouble":"1.0"}"#,
    ] {
        assert_eq!(aggregate(one), Ok(()), "{one}");
    }
    for other in [
        "2",
        r#"{"$numberInt":"2"}"#,
        r#"{"$symbol":"system.profile"}"#,
        r#"{"db":"admin","coll":"c"}"#,
        "[1]",
        "true",
        "null",
    ] {
        let refused = Err(RejectReason::CollectionName("aggregate"));
        assert_eq!(aggregate(other), refused, "{other}");
    }
    let find = validate_command(r#"{"find":{"$numberInt":"1"}}"#);
    assert_eq!(find, Err(RejectReason::CollectionName("find")));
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
        (
            r#"{"aggregate":"c","pipeline":[{"$changeStream":{}}]}"#,
            "never updates or deletes",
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

/// The form `multi-db.md` gives for the one kind of value an answer does not
/// spell as a filter takes it.
#[test]
fn a_filter_takes_generic_binary_as_extended_json() {
    let command = r#"{"find":"c","filter":{"b":{"$binary":{"base64":"3q0=","subType":"00"}}}}"#;
    let sent = parse_command(command).expect("accepted");
    let filter = sent.get_document("filter").expect("filter");
    assert_eq!(filter.get_binary_generic("b").ok(), Some(&vec![222, 173]));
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
