//! One `tools/list` entry as a caller is answered it: the static tool, with
//! `reason` as its grants have it. The schema is written out with the two
//! changed parts, never cloned.

use serde::{Serialize, Serializer};
use serde_json::{Value, json};

use crate::mcp::protocol::{Tool, ToolAnnotations, ToolMeta};

/// What the caller's grants say of `reason` on one tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReasonRule {
    /// Nothing for certain, or that none is needed: the entry stays as it is.
    AsListed,
    /// No call without one is answered.
    Always,
    /// The grants on these servers demand one, others do not.
    On(String),
}

/// Entries of the static lists answered as one `tools/list`.
#[derive(Debug, Serialize)]
pub struct ToolsListView {
    pub tools: Vec<ListedTool>,
}

#[derive(Debug)]
pub struct ListedTool {
    pub tool: &'static Tool,
    reason: ReasonRule,
}

impl ListedTool {
    pub fn new(tool: &'static Tool, reason: ReasonRule) -> Self {
        // An act demands one whatever the grant says, and its entry says so.
        let required = tool.input_schema["required"].as_array();
        let said = required.is_some_and(|names| names.iter().any(|name| name == REASON));
        Self {
            tool,
            reason: if said { ReasonRule::AsListed } else { reason },
        }
    }
}

const REASON: &str = "reason";

impl Serialize for ListedTool {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Entry<'a> {
            name: &'a str,
            title: &'a str,
            description: &'a str,
            input_schema: Schema<'a>,
            annotations: &'a ToolAnnotations,
            #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
            meta: Option<&'a ToolMeta>,
        }
        Entry {
            name: self.tool.name,
            title: self.tool.title,
            description: &self.tool.description,
            input_schema: Schema {
                listed: &self.tool.input_schema,
                reason: &self.reason,
            },
            annotations: &self.tool.annotations,
            meta: self.tool.meta.as_ref(),
        }
        .serialize(out)
    }
}

struct Schema<'a> {
    listed: &'a Value,
    reason: &'a ReasonRule,
}

/// One value of the schema: as listed, or with the caller's `reason`.
enum Part<'a> {
    AsListed(&'a Value),
    /// `properties`, with what `reason` is described as.
    Properties(&'a Value, String),
    /// `required`, with `reason` last.
    Required(&'a Value),
}

impl Serialize for Schema<'_> {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        let description = match self.reason {
            ReasonRule::AsListed => return self.listed.serialize(out),
            ReasonRule::Always => "Why you call; required.".to_owned(),
            ReasonRule::On(servers) => format!("Why you call; required on: {servers}."),
        };
        let always = *self.reason == ReasonRule::Always;
        let fields = self.listed.as_object().into_iter().flatten();
        out.collect_map(fields.map(|(key, value)| {
            let part = match key.as_str() {
                "properties" => Part::Properties(value, description.clone()),
                "required" if always => Part::Required(value),
                _ => Part::AsListed(value),
            };
            (key, part)
        }))
    }
}

impl Serialize for Part<'_> {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::AsListed(value) => value.serialize(out),
            Self::Properties(properties, description) => {
                let reason = json!({ "type": "string", "description": description });
                let properties = properties.as_object().into_iter().flatten();
                out.collect_map(properties.map(|(name, listed)| {
                    let rule = if name == REASON { &reason } else { listed };
                    (name, rule)
                }))
            }
            Self::Required(names) => {
                let names = names.as_array().into_iter().flatten();
                out.collect_seq(names.filter_map(Value::as_str).chain([REASON]))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::protocol::{CLUSTER_TOOLS_LIST, TOOLS_LIST};

    fn wire(tool: &'static Tool, reason: ReasonRule) -> Value {
        serde_json::to_value(ListedTool::new(tool, reason)).expect("serializes")
    }

    /// Every tool a grant can demand a reason for: all but the three that
    /// only tell the caller about itself.
    fn judged() -> impl Iterator<Item = &'static Tool> {
        let tools = TOOLS_LIST.tools.iter().chain(&CLUSTER_TOOLS_LIST.tools);
        tools.filter(|tool| {
            let required = tool.input_schema.get("required");
            required.is_some_and(|names| !names.as_array().unwrap().contains(&json!(REASON)))
        })
    }

    #[test]
    fn only_reason_differs_from_the_listed_entry() {
        assert_eq!(judged().count(), 18);
        for tool in judged() {
            let listed = wire(tool, ReasonRule::AsListed);
            for (rule, said) in [
                (ReasonRule::Always, "Why you call; required."),
                (
                    ReasonRule::On("a, b".into()),
                    "Why you call; required on: a, b.",
                ),
            ] {
                let always = rule == ReasonRule::Always;
                let mut expected = listed.clone();
                let schema = &mut expected["inputSchema"];
                schema["properties"][REASON]["description"] = json!(said);
                if always {
                    let required = schema["required"].as_array_mut().unwrap();
                    required.push(json!(REASON));
                }
                assert_eq!(wire(tool, rule), expected, "{}", tool.name);
            }
        }
    }

    #[test]
    fn an_act_is_listed_as_it_is() {
        for name in ["job_run", "k8s_restart"] {
            let mut tools = CLUSTER_TOOLS_LIST.tools.iter();
            let tool = tools.find(|tool| tool.name == name).expect(name);
            let listed = wire(tool, ReasonRule::AsListed);
            assert_eq!(wire(tool, ReasonRule::Always), listed);
        }
    }
}
