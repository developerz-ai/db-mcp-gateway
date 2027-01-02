---
name: serial-world-db-tests-nextest
description: Use when adding or renaming an it_db test marked #[serial_test::serial(world)], or one that creates roles or changes other cluster-wide Postgres state. Register it in .config/nextest.toml as well.
---

> House skill, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

# Exclusive DB tests need a nextest entry too

An `it_db` test that needs the database to itself is marked in two places:

1. On the test: `#[serial_test::serial(world)]` (readers that may overlap use `parallel(world)`).
2. Run `bin/regen-serial` after adding, removing, renaming or moving the test. It derives exact `test(=<module>::<test_name>)` entries from the `serial(world)` attributes in `tests/it_db/*.rs` and rewrites only the filter of `.config/nextest.toml`'s `threads-required = "num-test-threads"` override, retaining `binary(it_global)`. Commit the regenerated filter with the test change rather than hand-editing entries.

nextest runs tests in separate processes, so the in-process `serial_test` lock alone is not expected to serialize them there. The nextest override reserves all test threads so each matching test runs alone.

## Check

- Run `bin/regen-serial --check` to detect a stale generated filter without writing it.
- Run `bin/test --test it_offline isolation_guard::`. Its `every_serial_world_test_runs_alone_under_nextest` guard asserts that the override's exact-name entries match the `serial(world)` tests, rejecting both missing and stale names, including after a rename or move. The same module checks that every `it_db` test declares its world isolation.
- Tests that create roles should use unique names (a UUID suffix) and drop roles, schemas and grants before asserting, as `doctor_reports_rls_enabled_relations_the_read_role_owns` does.
