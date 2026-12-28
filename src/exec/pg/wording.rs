//! The gateway's words for a SQLSTATE, and for the server function that raised
//! it where one SQLSTATE covers unlike mistakes: the message is localised, the
//! function is not. Nothing here depends on the statement or on its data, so
//! an error raised over a row may be told all of it.

/// Wording for one SQLSTATE; anything not listed falls back to its class.
const BY_SQLSTATE: &[(&str, &str)] = &[
    (
        "08P01",
        "protocol violation; a $n without a param is refused so",
    ),
    ("0A000", "feature not supported"),
    ("21000", "subquery returned more than one row"),
    ("22001", "value too long for the target type"),
    ("22003", "numeric value out of range"),
    ("22004", "null value not allowed"),
    ("22007", "invalid date/time format"),
    ("22008", "date/time field value out of range"),
    ("22012", "division by zero"),
    ("2201B", "invalid regular expression"),
    ("22021", "invalid byte sequence for the encoding"),
    ("22023", "invalid parameter value"),
    ("22032", "invalid JSON text"),
    ("22P02", "invalid input syntax for the target type"),
    ("22P03", "invalid binary representation"),
    ("22P05", "character cannot be converted between encodings"),
    ("23502", "null value violates a not-null constraint"),
    ("23503", "foreign key constraint violated"),
    ("23505", "unique constraint violated"),
    ("23514", "check constraint violated"),
    ("23P01", "exclusion constraint violated"),
    ("25006", "cannot write in a read-only transaction"),
    ("25P02", "transaction is aborted"),
    ("3D000", "database does not exist"),
    ("3F000", "schema does not exist"),
    ("40001", "could not serialize access; retry the statement"),
    ("40P01", "deadlock detected"),
    ("42501", "permission denied"),
    ("42601", "syntax error"),
    ("42602", "invalid name"),
    ("42701", "column specified more than once"),
    ("42702", "column reference is ambiguous"),
    ("42703", "column does not exist"),
    ("42704", "object does not exist"),
    ("42712", "table name specified more than once"),
    ("42725", "function or operator is not unique"),
    ("42803", "column must appear in GROUP BY or an aggregate"),
    ("42804", "datatype mismatch"),
    ("42809", "wrong type of object for this use"),
    ("42846", "cannot cast between these types"),
    ("42883", "function or operator does not exist"),
    ("42P01", "relation does not exist"),
    ("42P02", "parameter does not exist"),
    ("42P18", "could not determine a data type"),
    ("54001", "statement too complex"),
    ("55P03", "lock not available"),
    ("P0001", "raised by a database function or trigger"),
    ("P0002", "query returned no rows"),
    ("P0003", "query returned more than one row"),
    ("P0004", "assertion failed in a database function"),
];

/// What one kind of mistake is told, by the server functions that raise it.
struct Raised {
    sqlstate: &'static str,
    /// What the names of those functions start with. They differ from one
    /// major version to the next.
    by: &'static [&'static str],
    wording: &'static str,
    /// How to get past it, where that takes no look at the statement.
    advice: Option<&'static str>,
}

const fn raised(
    sqlstate: &'static str,
    by: &'static [&'static str],
    wording: &'static str,
) -> Raised {
    Raised {
        sqlstate,
        by,
        wording,
        advice: None,
    }
}

impl Raised {
    const fn advised(self, advice: &'static str) -> Self {
        Self {
            advice: Some(advice),
            ..self
        }
    }
}

/// An unlisted function keeps its SQLSTATE's wording.
///
/// Advice against a value some row holds goes into the expression that reads
/// it: Postgres puts the conditions of a `WHERE` in an order of its own, and
/// the one that fails can come before the one that was to spare it.
const RAISED: &[Raised] = &[
    raised("22P02", &["enum_in"], "not a value of the enum type"),
    raised(
        "22P02",
        &["pg_strtoint"],
        "invalid input syntax for an integer",
    ),
    raised(
        "22P02",
        &["string_to_uuid"],
        "invalid input syntax for type uuid",
    ),
    raised(
        "22P02",
        &["boolin"],
        "invalid input syntax for type boolean",
    ),
    raised("22P02", &["json"], "invalid input syntax for type json"),
    raised(
        "22P02",
        &["float"],
        "invalid input syntax for a floating-point number",
    ),
    // `json_ereport_error` up to 15, `json_errsave_error` since. A character
    // that is in no JSON is raised by `report_untranslatable_char`.
    raised(
        "22P05",
        &["json"],
        "a JSON value holds an escape that text cannot store (\\u0000)",
    )
    // `chr(92)` is the backslash: one written out is lost to an agent that
    // forgets to escape it in its JSON. Two of them are one in the value, and
    // `u0000` behind those is only text: written `\u005c`, which is the same,
    // they leave no backslash before it. What stays of such an escape is taken
    // out, not replaced: not every encoding has a character to stand for it.
    .advised(
        "->, ->>, a cast to jsonb and the json functions fail on such a value whichever key they \
         read. In place of the column write replace(replace(col::text, chr(92) || chr(92), chr(92) \
         || 'u005c'), chr(92) || 'u0000', '')::json: it takes those escapes out and changes no \
         other value. A WHERE alone may run too late",
    ),
    raised(
        "22023",
        &[
            "elements_",
            "jsonb_array_length",
            "alen_",
            "populate_recordset_worker",
        ],
        "a JSON value that is not an array was read as one",
    )
    .advised(
        "in place of the argument write CASE WHEN jsonb_typeof(col) = 'array' THEN col END \
         (json_typeof for json). A WHERE alone may run too late",
    ),
    raised(
        "22023",
        &["jsonb_object_keys", "okeys_", "each_", "JsValueToJsObject"],
        "a JSON value that is not an object was read as one",
    )
    .advised(
        "in place of the argument write CASE WHEN jsonb_typeof(col) = 'object' THEN col END \
         (json_typeof for json). A WHERE alone may run too late",
    ),
    raised(
        "22023",
        &["cannotCastJsonbValue"],
        "a JSON value of another type was cast to a number or boolean",
    )
    .advised(
        "cast its text, which ->> gives: (col ->> 'key')::numeric, not (col -> 'key')::numeric",
    ),
    // The first since 16; one for each type before.
    raised(
        "22023",
        &[
            "DecodeTimezoneName",
            "timestamptz_zone",
            "timestamp_zone",
            "timetz_zone",
            "timestamptz_trunc_zone",
        ],
        "time zone name not recognized",
    )
    .advised("write one like 'UTC' or 'Europe/Paris'; pg_timezone_names lists them all"),
    raised(
        "42803",
        &["check_agg"],
        "an aggregate cannot stand here (in WHERE, ON or GROUP BY, or inside another); \
         HAVING filters groups",
    ),
    raised(
        "42809",
        &["make_scalar_array_op"],
        "ANY and ALL need an array on their right",
    )
    .advised(
        "a JSON array in `params` is one, a string needs a cast: ANY($1::text[]). For the \
         elements of a jsonb array: IN (SELECT jsonb_array_elements_text(col))",
    ),
    raised(
        "42883",
        &["op_error"],
        "operator does not exist for these types",
    ),
    raised(
        "42883",
        &["get_sort_group_operators"],
        "values of this type have no equality or no order",
    )
    .advised(
        "DISTINCT, GROUP BY, UNION and ORDER BY compare them: cast json to jsonb, any other type \
         to text",
    ),
    raised(
        "42P01",
        &["errorMissingRTE"],
        "missing FROM-clause entry for the table of",
    ),
];

/// Wording for a SQLSTATE class (its first two characters).
const BY_CLASS: &[(&str, &str)] = &[
    ("22", "data exception"),
    ("23", "integrity constraint violated"),
    ("25", "invalid transaction state"),
    ("40", "transaction rolled back"),
    ("42", "syntax error or access rule violation"),
    ("54", "program limit exceeded"),
    ("55", "object not in the required state"),
    ("P0", "error raised by a database function"),
    ("XX", "internal error in the database server"),
];

const UNKNOWN: &str = "statement rejected by the database";

fn raised_as(sqlstate: &str, raised_by: Option<&str>) -> Option<&'static Raised> {
    let routine = raised_by?;
    RAISED.iter().find(|raised| {
        raised.sqlstate == sqlstate && raised.by.iter().any(|start| routine.starts_with(start))
    })
}

pub(super) fn wording(sqlstate: &str, raised_by: Option<&str>) -> &'static str {
    let lookup = |table: &[(&str, &'static str)], key: &str| {
        table.iter().find(|(k, _)| *k == key).map(|(_, text)| *text)
    };
    raised_as(sqlstate, raised_by)
        .map(|raised| raised.wording)
        .or_else(|| lookup(BY_SQLSTATE, sqlstate))
        .or_else(|| lookup(BY_CLASS, sqlstate.get(..2).unwrap_or(sqlstate)))
        .unwrap_or(UNKNOWN)
}

/// How to get past an error whose cause its SQLSTATE and the function that
/// raised it say in full.
pub(super) fn advice(sqlstate: &str, raised_by: Option<&str>) -> Option<&'static str> {
    raised_as(sqlstate, raised_by)?.advice
}

#[cfg(test)]
#[path = "wording_tests.rs"]
mod tests;
