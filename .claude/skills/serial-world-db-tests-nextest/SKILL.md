---
name: serial-world-db-tests-nextest
description: Use when adding or renaming an it_db test marked #[serial_test::serial(world)], or one that creates roles or changes other cluster-wide Postgres state. Register it in .config/nextest.toml as well.
---

> House skill, owned by this repository's maintainers. Correct it in place; setup never overwrites it.

# Exclusive DB tests need a nextest entry too

An `it_db` test that needs the database to itself is marked in two places:

1. On the test: `#[serial_test::serial(world)]` (readers that may overlap use `parallel(world)`).
2. In `.config/nextest.toml`: add `test(=<module>::<test_name>)` to the `binary(it_db) & (...)` list in the test-group override filter, next to the existing entries such as `cli_doctor::doctor_reports_a_column_only_write_grant`.

nextest runs tests in separate processes, so the in-process `serial_test` lock alone is not expected to serialize them there. The nextest test group covers that.

## Check

- The filter uses exact match (`test(=...)`), so a renamed or moved test silently drops out of the group. Update the entry in the same change.
- Tests that create roles should use unique names (a UUID suffix) and drop roles, schemas and grants before asserting, as `doctor_reports_rls_enabled_relations_the_read_role_owns` does.
