//! Postgres `describe_schema` payloads, one per [`Detail`], from the
//! adapter's rows (see `DbAdapter::describe_schema`). `schemas` is listed
//! when the call named no schema.

use serde::Serialize;
use serde_json::Value;

use crate::exec::ExecResult;

use super::super::DATA_NOTICE;
use super::super::tabular::caps::MaxBytes;
use super::Detail;
use super::size::{Completeness, Listed, fit};

const SCAN_CUT: &str = "the catalog holds more than one call reads, so there are tables that are \
                        not named here: reach them with `schema`, `table` or a `search` that \
                        matches fewer names";

#[derive(Debug, Serialize)]
struct ColumnView {
    name: String,
    data_type: String,
    nullable: bool,
}

#[derive(Debug, Serialize)]
struct TableView {
    schema: String,
    name: String,
    columns: Vec<ColumnView>,
}

#[derive(Debug, Serialize)]
struct NameView<'a> {
    schema: &'a str,
    name: &'a str,
    kind: &'a str,
}

/// One relation at `detail: full`; the JSON parts are the server's,
/// passed through.
#[derive(Debug, Serialize)]
struct FullView<'a> {
    schema: &'a str,
    name: &'a str,
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'a str>,
    row_estimate: Option<i64>,
    columns: &'a Value,
    primary_key: &'a Value,
    foreign_keys: &'a Value,
    indexes: &'a Value,
}

impl Listed for TableView {
    fn schema(&self) -> Option<&str> {
        Some(&self.schema)
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl Listed for NameView<'_> {
    fn schema(&self) -> Option<&str> {
        Some(self.schema)
    }

    fn name(&self) -> &str {
        self.name
    }
}

impl Listed for FullView<'_> {
    fn schema(&self) -> Option<&str> {
        Some(self.schema)
    }

    fn name(&self) -> &str {
        self.name
    }
}

#[derive(Debug, Serialize)]
struct Payload<T> {
    /// Set with tables, listed or only named in `omitted` and `hint`: names,
    /// comments and defaults are the target's.
    #[serde(skip_serializing_if = "Option::is_none")]
    data_notice: Option<&'static str>,
    /// Ahead of the listing, where a client that shows only the head of a
    /// long result still shows it.
    #[serde(flatten)]
    completeness: Completeness,
    #[serde(skip_serializing_if = "Option::is_none")]
    schemas: Option<Vec<String>>,
    tables: Vec<T>,
}

/// A rendered listing.
#[derive(Debug)]
pub(super) struct Listing {
    /// Tables (or collections) in `text`.
    pub count: usize,
    pub truncated: bool,
    /// The payload's JSON.
    pub text: String,
}

/// `otherwise`: what the hint says beside the listing's size. `Err` when a row
/// is not the shape the adapter documents.
pub(super) fn render(
    detail: Detail,
    result: &ExecResult,
    schemas: Option<Vec<String>>,
    max_bytes: Option<MaxBytes>,
    otherwise: Option<String>,
) -> Result<Listing, ()> {
    let beside = Beside {
        schemas,
        otherwise,
        max_bytes,
        scan_cut: result.truncated,
    };
    match detail {
        Detail::Columns => to_json(assemble_tables(result)?, beside),
        Detail::Names => {
            let tables: Result<Vec<_>, ()> = result.rows.iter().map(|r| name_view(r)).collect();
            to_json(tables?, beside)
        }
        Detail::Full => {
            let tables: Result<Vec<_>, ()> = result.rows.iter().map(|r| full_view(r)).collect();
            to_json(tables?, beside)
        }
    }
}

/// What goes with the tables, whatever their shape.
#[derive(Debug)]
struct Beside {
    schemas: Option<Vec<String>>,
    otherwise: Option<String>,
    max_bytes: Option<MaxBytes>,
    scan_cut: bool,
}

fn to_json<T: Serialize + Listed>(mut tables: Vec<T>, beside: Beside) -> Result<Listing, ()> {
    // Before the cut: what it drops is still named.
    let data_notice = (!tables.is_empty()).then_some(DATA_NOTICE);
    let mut completeness = fit(
        &mut tables,
        beside.max_bytes,
        beside.scan_cut.then_some(SCAN_CUT),
    );
    completeness.hint = match (completeness.hint, beside.otherwise) {
        (Some(size), Some(other)) => Some(format!("{size}; {other}")),
        (size, other) => size.or(other),
    };
    let (count, truncated) = (tables.len(), completeness.truncated);
    let payload = Payload {
        data_notice,
        completeness,
        schemas: beside.schemas,
        tables,
    };
    let text = serde_json::to_string(&payload).map_err(|_| ())?;
    Ok(Listing {
        count,
        truncated,
        text,
    })
}

fn text(value: &Value) -> Result<&str, ()> {
    value.as_str().ok_or(())
}

fn name_view(row: &[Value]) -> Result<NameView<'_>, ()> {
    match row {
        [schema, name, kind] => Ok(NameView {
            schema: text(schema)?,
            name: text(name)?,
            kind: text(kind)?,
        }),
        _ => Err(()),
    }
}

fn full_view(row: &[Value]) -> Result<FullView<'_>, ()> {
    let [
        schema,
        name,
        kind,
        comment,
        row_estimate,
        columns,
        primary_key,
        foreign_keys,
        indexes,
    ] = row
    else {
        return Err(());
    };
    Ok(FullView {
        schema: text(schema)?,
        name: text(name)?,
        kind: text(kind)?,
        comment: comment.as_str(),
        row_estimate: row_estimate.as_i64(),
        columns,
        primary_key,
        foreign_keys,
        indexes,
    })
}

/// Group `information_schema.columns` rows by `(schema, table_name)` into the
/// nested `tables` shape clients want. When the scan was capped, the last
/// table may be missing columns, so it is dropped: every table returned is
/// complete.
fn assemble_tables(result: &ExecResult) -> Result<Vec<TableView>, ()> {
    let mut tables: Vec<TableView> = Vec::new();
    for row in &result.rows {
        let [schema, table, column, data_type, is_nullable] = row.as_slice() else {
            return Err(());
        };
        let (schema, table) = (text(schema)?, text(table)?);
        let column = ColumnView {
            name: text(column)?.to_string(),
            data_type: text(data_type)?.to_string(),
            // `is_nullable` from information_schema is the text "YES"/"NO".
            nullable: is_nullable.as_str() == Some("YES"),
        };
        match tables.last_mut() {
            Some(t) if t.schema == schema && t.name == table => t.columns.push(column),
            _ => tables.push(TableView {
                schema: schema.to_string(),
                name: table.to_string(),
                columns: vec![column],
            }),
        }
    }
    if result.truncated {
        tables.pop();
    }
    Ok(tables)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
