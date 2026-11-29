# Spec 052: re-pin to DuckDB v2.0.1 - the v2.0 branch's latest release, as community builds

- **Status**: in progress
- **Date**: 2026-11-29
- **Author**: hugr lab
- **Asked by**: the owner (2026-11-29): move everything to DuckDB v2.0.1 - tresor, duckdb-acl (its spec 185), acl-otel,
  hugr-node - and from now on follow DuckDB's v2.0 branch, building for its latest release, as
  duckdb/community-extensions does
- **Supersedes**: specs/038's choice of extension-ci-tools `main`

## Summary

tresor 0.2.0 was tagged on DuckDB v2.0.0 while v2.0.1 was out; an extension loads only into the DuckDB it was built
for, and community-extensions builds for the latest (its build.yml: `DUCKDB_LATEST_STABLE: v2.0.1`, duckdb_commit
8d78114, `_extension_distribution.yml@v2.0-cyanoptera`, `ci_tools_version: v2.0-cyanoptera`). The pins follow the
community build:

- **duckdb** d54cbbe -> 8d78114, the tag `v2.0.1` (1168 commits on the v2.0 branch).
- **extension-ci-tools** fe955ed (main) -> c551a04, the `v2.0-cyanoptera` branch's head. That branch now holds
  everything main had at fe955ed (#432 clang-cl, #434, the wasm_threads backport #490) - main's choice in specs/038 was
  only because the branch lacked them.
- **distribution.yml**: `uses: …@v2.0-cyanoptera`, `duckdb_version: v2.0.1`, `ci_tools_version: v2.0-cyanoptera`.
- **The test-only extensions**, as duckdb's tree pins them at v2.0.1 (`check_extension_pins.sh`): httpfs 77392a7 ->
  f71cfdb, postgres_scanner c0f5a3c -> 8b9d0bb, iceberg 4c0c087 -> f979b5b, avro 758fb60 -> 4176191 (with duckdb's
  patches, as before).
- **The wasm browser test**: DuckDB-wasm's shell on v2.0.1 (duckdb-wasm gh-pages 59400f4, "Web shell: DuckDB v2.0.1").
- **`ACL_COMMIT`**: duckdb-acl on 8d78114 (its spec 185).
- **The docs**: DuckDB 2.0's latest release (2.0.1) instead of exactly 2.0.0; the client packages for 2.0.1 (Python
  2.0.1, duckdb-go v2.20001.0, the Rust crate 1.20001.0, JDBC 2.0.1.0).

No tresor release is needed for community: it builds the released v0.2.0 at its `repo.ref` for v2.0.1 already.

## Rule from now on

A new 2.0.x release moves tresor, duckdb-acl, acl-otel and hugr-node together, to the tag community builds for.

## What changed in duckdb that tresor meets

Nothing tresor implements or calls: it builds at 8d78114 with no source change (the secret manager, the storage and
catalog interfaces, `HTTPUtil` unchanged for tresor), as it built at the v2.0 branch's 4569c0a for mssql's
acceptance (specs/050).

## Testing

Run locally at 8d78114 (2026-11-29): `test/sql/*` (63 assertions, 44 skipped as without a service); `test_attach.sh`
on the built-in client and on DuckDB's (1528 assertions each); the consumers with a Postgres (58); `smoke_load.sh`;
`check_extension_pins.sh`.

Planned: at 8d78114, locally (macOS, `GEN=ninja`, `TRESOR_TEST_HTTPFS=1 TRESOR_TEST_CONSUMERS=1`): `test/sql/*`,
`test_attach.sh` on both HTTP clients, the consumers with a Postgres, `smoke_load.sh`, `test_keycloak.sh` with
duckdb-acl on 8d78114; then CI (the wasm build in DuckDB-wasm 2.0.1's shell) and the Distribution build dispatched on
the branch before the merge.
