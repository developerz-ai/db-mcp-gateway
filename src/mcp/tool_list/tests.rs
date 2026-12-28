use serde_json::{Value, json};

use crate::mcp::protocol::{
    CLUSTER_TOOLS_LIST, GET_QUERY_HISTORY_TOOL, LIST_SERVERS_TOOL, ListedTool,
    NAMESPACED_CLUSTER_TOOLS_LIST, READ_ONLY_TOOLS_LIST, ReasonRule, TOOLS_LIST, ToolsListResult,
};

fn tools(list: &'static ToolsListResult) -> Vec<Value> {
    let listed = |tool| ListedTool::new(tool, ReasonRule::AsListed);
    let entries = list.tools.iter().map(listed);
    entries
        .map(|entry| serde_json::to_value(entry).unwrap())
        .collect()
}

#[test]
fn list_servers_comes_first() {
    assert_eq!(tools(&TOOLS_LIST)[0]["name"], LIST_SERVERS_TOOL);
}

/// `additionalProperties: false` hides any argument the schema omits, so
/// history pagination must be advertised explicitly.
#[test]
fn get_query_history_advertises_cursor_reason_and_limit_ceiling() {
    let tools = tools(&TOOLS_LIST);
    let history = tools
        .iter()
        .find(|t| t["name"] == GET_QUERY_HISTORY_TOOL)
        .expect("get_query_history advertised");
    let props = &history["inputSchema"]["properties"];
    assert_eq!(props["cursor"]["type"], "string");
    assert_eq!(props["limit"]["maximum"], 1000);
    assert_eq!(props["reason"]["type"], "string");
}

/// The two lists are one surface: swapping the annotations back yields the
/// same tools, in the same order, with the same text and schemas.
#[test]
fn the_read_only_list_differs_only_in_the_hints_of_the_query_tools() {
    let mutating = tools(&TOOLS_LIST);
    let read_only = tools(&READ_ONLY_TOOLS_LIST);
    assert_eq!(mutating.len(), read_only.len());

    let mut changed = Vec::new();
    for (before, mut after) in mutating.into_iter().zip(read_only) {
        if before["annotations"] != after["annotations"] {
            assert_eq!(
                after["annotations"],
                json!({ "readOnlyHint": true, "openWorldHint": false })
            );
            changed.push(before["name"].clone());
            after["annotations"] = before["annotations"].clone();
        }
        assert_eq!(before, after);
    }
    assert_eq!(changed, [json!("explain"), json!("run_query")]);
}

/// `additionalProperties: false` refuses what the schema omits, and an agent
/// told to say why it calls says it everywhere.
#[test]
fn every_tool_takes_a_reason() {
    for list in [
        &TOOLS_LIST,
        &CLUSTER_TOOLS_LIST,
        &NAMESPACED_CLUSTER_TOOLS_LIST,
    ] {
        for tool in tools(list) {
            let reason = &tool["inputSchema"]["properties"]["reason"];
            assert_eq!(reason["type"], "string", "{}", tool["name"]);
        }
    }
}

/// A client may resend an idempotent call after a dropped connection without
/// asking, so only a call whose repeat changes nothing may say so — never one
/// that can write, start a job or mint a credential.
#[test]
fn only_a_harmless_repeat_is_marked_idempotent() {
    let marked: Vec<Value> = [tools(&TOOLS_LIST), tools(&CLUSTER_TOOLS_LIST)]
        .concat()
        .into_iter()
        .filter(|tool| tool["annotations"]["idempotentHint"] == true)
        .map(|tool| tool["name"].clone())
        .collect();
    let harmless = ["explain", "advance_fence", "cancel_query"];
    assert_eq!(marked, harmless.map(Value::from));
}

/// Without it Claude Code hands the model a file reference in place of a
/// schema over 50,000 characters; it ignores a value above 500,000.
#[test]
fn describe_schema_asks_to_be_shown_whole() {
    let tools = tools(&TOOLS_LIST);
    let schema = tools
        .iter()
        .find(|tool| tool["name"] == "describe_schema")
        .expect("describe_schema advertised");
    let chars = &schema["_meta"]["anthropic/maxResultSizeChars"];
    let chars = chars.as_u64().expect("a number");
    assert!((50_001..=500_000).contains(&chars), "{chars}");
    assert_eq!(tools.iter().filter(|t| t.get("_meta").is_some()).count(), 1);
}
