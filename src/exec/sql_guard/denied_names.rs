//! The names the guard refuses whatever the Postgres role may do, grouped by
//! why. `denylist` answers for them.

use Denied::{Exact, OrColumn, Prefix};

/// Names refused for one reason. `why` ends the refusal's message.
#[derive(Debug)]
pub(super) struct Family {
    pub(super) why: &'static str,
    pub(super) names: &'static [Denied],
}

/// Functions the gateway always blocks, regardless of the Postgres role's
/// privileges. Matched case-insensitively on the last name component, so a
/// schema-qualified call (`pg_catalog.pg_read_file`) is caught too.
///
/// This is layer three. The DB role is layer one and the read-only
/// transaction layer two; the list exists for the functions those two do not
/// stop — ones a read-only transaction still runs, or that run SQL the guard
/// never sees.
///
/// Extensions' names are exact unless every name of the family is as bad: a
/// column named `http_status` is ordinary.
pub(super) const DENIED_FUNCTIONS: &[Family] = &[
    Family {
        why: "it reaches files or large objects on the database server; the gateway reads tables",
        names: &[
            Exact("pg_read_file"),
            Exact("pg_read_file_old"),
            Exact("pg_read_binary_file"),
            Exact("pg_stat_file"),
            Exact("pg_current_logfile"),
            Exact("pg_ls_dir"),
            Prefix("pg_ls_", "pg_ls_*"),
            Prefix("pg_file_", "pg_file_*"),
            Exact("pg_logdir_ls"),
            Exact("lo_export"),
            Exact("lo_import"),
            Prefix("lo_", "lo_*"),
            Exact("loread"),
            Exact("lowrite"),
            Prefix("autoprewarm_", "autoprewarm_*"),
            Exact("yb_query_diagnostics"),
        ],
    },
    // Would outlive the query on a pooled connection. `set_limit` is
    // pg_trgm's: it sets `pg_trgm.similarity_threshold`.
    Family {
        why: "it changes the session, which the next caller shares; the gateway sets the \
              statement timeout itself",
        names: &[Exact("set_config"), Exact("setseed"), Exact("set_limit")],
    },
    Family {
        why: "it takes a lock other sessions wait on; a read needs none",
        names: &[
            Prefix("pg_advisory_", "pg_advisory_*"),
            Prefix("pg_try_advisory_", "pg_try_advisory_*"),
        ],
    },
    Family {
        why: "it stops other sessions' work; the cancel_query tool stops your own",
        names: &[
            Exact("pg_cancel_backend"),
            Exact("pg_terminate_backend"),
            Exact("yb_cancel_transaction"),
            Exact("yb_cancel_query_diagnostics"),
        ],
    },
    // The functions under the views in [`DENIED_RELATIONS`].
    Family {
        why: STATEMENTS,
        names: &[
            Exact("pg_stat_get_activity"),
            Prefix("pg_stat_get_backend_", "pg_stat_get_backend_*"),
            Exact("pg_prepared_statement"),
            Exact("yb_pg_stat_get_queries"),
        ],
    },
    Family {
        why: "it wipes statistics others read; that is the operator's",
        names: &[
            Exact("pg_stat_statements_reset"),
            Prefix("pg_stat_reset", "pg_stat_reset*"),
        ],
    },
    // A read-only transaction stops changes to rows, not to the server, its
    // WAL or a table's pages.
    Family {
        why: "it changes how the database server runs or stores data; that is the operator's",
        names: &[
            Exact("pg_reload_conf"),
            Prefix("pg_rotate_logfile", "pg_rotate_logfile*"),
            Exact("pg_promote"),
            Exact("pg_switch_wal"),
            Exact("pg_wal_replay_pause"),
            Exact("pg_wal_replay_resume"),
            Exact("pg_backup_start"),
            Exact("pg_backup_stop"),
            Exact("pg_start_backup"),
            Exact("pg_stop_backup"),
            Exact("pg_log_backend_memory_contexts"),
            Exact("pg_log_standby_snapshot"),
            Exact("pg_import_system_collations"),
            Prefix("heap_force_", "heap_force_*"),
            Exact("pg_truncate_visibility_map"),
        ],
    },
    // Slots hand out row data of tables the role may not `SELECT`.
    Family {
        why: "it reads or changes replication state; that is the operator's",
        names: &[
            Exact("pg_replication_slot_advance"),
            Exact("pg_drop_replication_slot"),
            Prefix("pg_logical_slot_", "pg_logical_slot_*"),
            Prefix("pg_create_", "pg_create_*"),
            Prefix("pg_copy_", "pg_copy_*"),
            Prefix("pg_replication_origin_", "pg_replication_origin_*"),
        ],
    },
    // A read-only transaction delivers both on its commit, to every
    // `LISTEN`er or logical-decoding consumer (job queues, CDC pipelines).
    Family {
        why: "it sends a message to other sessions",
        names: &[Exact("pg_notify"), Exact("pg_logical_emit_message")],
    },
    // A denied call inside the text would run unseen. `run_command_on_*` is
    // Citus's, `crosstab*` and `connectby` tablefunc's, `xpath_table` xml2's.
    Family {
        why: "it runs SQL the gateway cannot check; send that SQL as the statement itself",
        names: &[
            Prefix("query_to_xml", "query_to_xml*"),
            Prefix("cursor_to_xml", "cursor_to_xml*"),
            Prefix("table_to_xml", "table_to_xml*"),
            Prefix("schema_to_xml", "schema_to_xml*"),
            Prefix("database_to_xml", "database_to_xml*"),
            Prefix("dblink", "dblink*"),
            Exact("ts_stat"),
            Exact("ts_rewrite"),
            Prefix("crosstab", "crosstab*"),
            Exact("connectby"),
            Exact("xpath_table"),
            Prefix("pgr_", "pgr_*"),
            Prefix("run_command_on_", "run_command_on_*"),
            Exact("master_run_on_worker"),
        ],
    },
    Family {
        why: BACKGROUND,
        names: &[
            Prefix("pg_background_", "pg_background_*"),
            OrColumn("schedule"),
            Exact("schedule_in_database"),
            Exact("alter_job"),
            Exact("unschedule"),
        ],
    },
    // The `http` extension, pg_net, `aws_lambda` and `aws_s3`.
    Family {
        why: "it makes the database server call another service",
        names: &[
            Exact("query_export_to_s3"),
            Exact("table_import_from_s3"),
            OrColumn("invoke"),
            Exact("http"),
            Exact("http_get"),
            Exact("http_post"),
            Exact("http_put"),
            Exact("http_patch"),
            Exact("http_delete"),
            Exact("http_head"),
            Exact("http_set_curlopt"),
            Exact("http_reset_curlopt"),
        ],
    },
    Family {
        why: "TREAT(x AS f) calls the function f; convert with CAST(x AS type)",
        names: &[OrColumn("treat")],
    },
];

const STATEMENTS: &str = "it shows other sessions' statements; use the db_activity tool for what \
     runs now, get_query_history for your own past calls";
pub(super) const BACKGROUND: &str = "it holds or schedules SQL that runs outside your call";

/// Relations the gateway never reads for a caller: each row is another
/// session's statement text or plan, and every identity on a `(server,
/// database)` shares one role, so Postgres shows them all. Refused wherever
/// the name is written — table, function (`pg_stat_statements(true)`) or
/// alias. `pg_stat_statements_info` (eviction count, reset time) stays
/// readable. pg_cron's `job_run_details` is here too, so a role with `cron`
/// on its `search_path` cannot read it unqualified; its `job` table is not —
/// the name is too common — and is the operator's to revoke (spec 03 §guard).
pub(super) const DENIED_RELATIONS: &[Family] = &[
    Family {
        why: STATEMENTS,
        names: &[
            Exact("pg_stat_activity"),
            Exact("pg_stat_statements"),
            Exact("pg_prepared_statements"),
            Exact("pg_stat_monitor"),
            Exact("yb_terminated_queries"),
            Exact("citus_stat_activity"),
            Exact("citus_dist_stat_activity"),
            Exact("citus_lock_waits"),
            Exact("citus_stat_statements"),
            Exact("aurora_stat_activity"),
            Exact("pg_show_plans"),
            Exact("pg_show_plans_q"),
            Exact("pg_store_plans"),
            Exact("pg_stat_kcache_detail"),
            Prefix("pg_qualstats", "pg_qualstats*"),
        ],
    },
    Family {
        why: BACKGROUND,
        names: &[Exact("job_run_details")],
    },
];

/// Schemas whose every function and relation is refused, reported as
/// `<schema>.*`: pg_cron's functions schedule SQL text and its tables hold
/// every scheduled command the shared role owns.
pub(super) const DENIED_SCHEMAS: &[(&str, &str)] = &[("cron", "cron.*")];

/// One denylist entry. In a family, an exact name comes before the prefix it
/// falls under, so it is reported as itself.
#[derive(Debug, Clone, Copy)]
pub(super) enum Denied {
    Exact(&'static str),
    /// An exact name that is also an ordinary word for a column, whose
    /// function takes two arguments or more: `x.name` passes one, so it can
    /// only be the column.
    OrColumn(&'static str),
    /// `(prefix, label)` — the label is what the error reports.
    Prefix(&'static str, &'static str),
}
