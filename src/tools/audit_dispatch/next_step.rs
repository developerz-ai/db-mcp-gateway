//! The next step for one particular refusal, where the hint its code usually
//! carries would send the agent the wrong way: `describe_schema` does not fix
//! an unbound `$1`, nor does "send a read" fix a typo.

use crate::exec::DbRejection;
use crate::exec::sql_guard::{Call, GuardError};

use super::types::RejectionDetail;

const ANSWERED: &str = "take the name from `near_misses` or `db_hint` if what you meant is there, \
                        else call describe_schema with `search` set to a part of it";
const COLUMN: &str = "call describe_schema with `table` set to the table you read: it lists the \
                      real column names; or with `search` to find a column by name";
const RELATION: &str = "call describe_schema with `search` set to part of the name: it looks in \
                        every schema; outside `public`, write schema.table";
const AMBIGUOUS: &str = "write the column with the table or alias it comes from (`o.id`)";
const FUNCTION: &str = "no function you may call has that name: take the one you meant from \
                        `near_misses`";
const ARGUMENTS: &str = "no function or operator of that name takes these argument types: check \
                         the name, compare the types with a signature in `near_misses` or the \
                         column types describe_schema lists, and cast (`x::uuid`)";
const TYPES: &str = "nothing takes these argument types: compare them with the column types \
                     describe_schema lists, and cast (`x::uuid`)";
const PARAMS: &str = "give `params` one value per $n in the statement, in order, or write the \
                      value into the statement";
const UNTYPED: &str = "cast the placeholder to the type you mean (`$1::text`)";
const VALUE: &str = "a value does not fit the type it is read as: check the column's type with \
                     describe_schema and cast or rewrite the value";

/// What the body says of a statement the target refused.
pub(super) fn rejection_detail(rejection: &DbRejection) -> RejectionDetail {
    RejectionDetail {
        position: rejection.position(),
        db_hint: rejection.hint().map(str::to_owned),
        near_misses: rejection.near_misses().to_vec(),
        next_step: after_rejection(rejection),
    }
}

/// By SQLSTATE. `None` where the code's own hint already fits, and for the
/// engines that answer no SQLSTATE.
fn after_rejection(rejection: &DbRejection) -> Option<&'static str> {
    Some(match rejection.sqlstate() {
        // The refusal already holds names that exist: no lookup is needed.
        "42703" | "42P01" if !rejection.near_misses().is_empty() || rejection.hint().is_some() => {
            ANSWERED
        }
        "42703" => COLUMN,
        "42P01" => RELATION,
        "42702" => AMBIGUOUS,
        "42883" if names_functions(rejection) => FUNCTION,
        "42883" => ARGUMENTS,
        "42804" | "42846" => TYPES,
        // `08P01`: how a placeholder nothing was bound to is refused.
        "42P02" | "08P01" => PARAMS,
        "42P18" => UNTYPED,
        "22P02" | "22003" | "22007" | "22008" => VALUE,
        "22P05" | "22023" | "42809" if rejection.hint().is_some() => {
            "do what `db_hint` says and call again"
        }
        _ => return None,
    })
}

/// Whether the near misses of an unknown function are other names. Of one that
/// exists with other arguments they are its signatures, `round(numeric,integer)`.
fn names_functions(rejection: &DbRejection) -> bool {
    let first = rejection.near_misses().first();
    first.is_some_and(|near| !near.ends_with(')'))
}

/// By what the guard refused. `None` for a statement type: the code's own
/// hint says which ones a grant covers.
pub(super) fn after_guard(refused: &GuardError) -> Option<&'static str> {
    Some(match refused {
        GuardError::Parse(_) => UNPARSED,
        GuardError::MultiStatement(_) => "send one statement per call",
        GuardError::ExplainAnalyze => {
            "call the explain tool with the bare statement; `analyze: true` runs a read for real \
             timings, a write can only be planned, without it"
        }
        GuardError::ExplainAnalyzeWrite => {
            "a write can only be planned: call again without ANALYZE, or without `analyze: true`"
        }
        GuardError::ExplainShow => "send the SHOW by itself with run_query",
        // `r.http` may be a column that has a denied function's name.
        GuardError::DeniedFunction(call) if matches!(call.part, Call::AfterADot(_)) => {
            "if it is a column, write it without its table or alias and call again; if it is the \
             function, no grant allows it"
        }
        GuardError::DeniedFunction(_) => {
            "no grant allows this function; get the answer without it, do not retry"
        }
        GuardError::DeniedRelation(_) => {
            "db_activity lists your own running statements; no grant allows this relation"
        }
        GuardError::Locking | GuardError::SelectInto => "drop that clause and call again",
        _ => return None,
    })
}

/// SQL the gateway could not parse: a typo, not a missing grant.
pub(super) const UNPARSED: &str =
    "fix the syntax there: `sql` must be one complete statement in the server's own dialect";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::Access;
    use crate::exec::sql_guard::check_sql;

    fn after(sqlstate: &str) -> Option<&'static str> {
        after_rejection(&DbRejection::new(sqlstate, "m", "app"))
    }

    #[test]
    fn a_wrong_name_leads_to_one_cheap_describe_schema_call() {
        for (sqlstate, argument) in [("42703", "`table`"), ("42P01", "`search`")] {
            let step = after(sqlstate).expect(sqlstate);
            assert!(step.contains("describe_schema"), "{sqlstate}: {step}");
            assert!(step.contains(argument), "{sqlstate}: {step}");
        }
    }

    /// What is in the body already is cheaper than any call.
    #[test]
    fn names_the_refusal_holds_come_before_a_lookup() {
        for sqlstate in ["42703", "42P01"] {
            let bare = DbRejection::new(sqlstate, "m", "app");
            let near = bare.clone().with_near_misses(vec!["email".into()]);
            let hinted = bare.with_hint(Some("columns: id, email"), "app");
            for answered in [near, hinted] {
                assert_eq!(after_rejection(&answered), Some(ANSWERED), "{sqlstate}");
            }
        }
    }

    /// A cast does not find a function by a name it does not have.
    #[test]
    fn a_misspelled_function_is_not_a_question_of_types() {
        let near = |names: &[&str]| {
            let names = names.iter().map(|name| (*name).to_owned()).collect();
            after_rejection(&DbRejection::new("42883", "m", "app").with_near_misses(names))
        };
        assert_eq!(near(&["round", "\"Round\""]), Some(FUNCTION));
        assert_eq!(near(&["round(numeric,integer)"]), Some(ARGUMENTS));
        assert_eq!(near(&[]), Some(ARGUMENTS));
    }

    /// These are `syntax_error` too, whose own hint is about names.
    #[test]
    fn a_refusal_about_types_or_params_says_so() {
        assert!(after("42883").is_some_and(|step| step.contains("cast")));
        assert!(after("42P02").is_some_and(|step| step.contains("`params`")));
        assert!(after("08P01").is_some_and(|step| step.contains("`params`")));
        assert!(after("42702").is_some_and(|step| step.contains("alias")));
        assert!(after("42P18").is_some_and(|step| step.contains("$1::text")));
        assert!(after("22P02").is_some_and(|step| step.contains("type")));
    }

    #[test]
    fn a_refusal_the_db_hint_solves_points_there() {
        for sqlstate in ["22P05", "22023", "42809"] {
            let bare = DbRejection::new(sqlstate, "m", "app");
            assert_eq!(after_rejection(&bare), None, "{sqlstate}");
            let hinted = bare.with_hint(Some("use regexp_replace"), "app");
            let step = after_rejection(&hinted).expect(sqlstate);
            assert!(step.contains("`db_hint`"), "{sqlstate}: {step}");
        }
    }

    #[test]
    fn a_plain_syntax_error_keeps_the_codes_own_hint() {
        for sqlstate in ["42601", "42803", "P0001", "WRONGTYPE", "13"] {
            assert_eq!(after(sqlstate), None, "{sqlstate}");
        }
    }

    #[test]
    fn a_guard_refusal_is_not_always_a_missing_grant() {
        assert_eq!(after_guard(&GuardError::Parse(None)), Some(UNPARSED));
        let analyze = after_guard(&GuardError::ExplainAnalyze);
        assert!(analyze.is_some_and(|step| step.contains("`analyze: true` runs a read")));
        assert!(analyze.is_some_and(|step| step.contains("a write can only be planned")));
        // Neither is waiting for a grant.
        let write = after_guard(&GuardError::ExplainAnalyzeWrite);
        assert!(write.is_some_and(|step| step.contains("without ANALYZE")));
        // The message says how to write a column of that name: so does this.
        let denied = |sql| {
            let refused = check_sql(sql, Access::ReadOnly).expect_err(sql);
            after_guard(&refused).expect(sql)
        };
        assert!(denied("SELECT r.http FROM requests r").contains("without its table or alias"));
        assert!(denied("SELECT http('x')").contains("do not retry"));
        let show = after_guard(&GuardError::ExplainShow);
        assert!(show.is_some_and(|step| step.contains("run_query")));
        assert_eq!(after_guard(&GuardError::NotAllowed("DROP")), None);
    }
}
