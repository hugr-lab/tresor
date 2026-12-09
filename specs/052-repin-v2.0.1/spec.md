# Spec 052: re-pin to DuckDB v2.0.1 - the v2.0 branch's latest release, as community builds

- **Status**: implemented (#103)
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
- **extension-ci-tools** fe955ed (main) -> c551a04, the `v2.0-cyanoptera` branch's head. fe955ed is its ancestor, so
  the branch holds everything main had there (#432 clang-cl, #434, #440) - main's choice in specs/038 was only because
  the branch lacked them - and adds the wasm_threads backports (#489, #490: `USE_WASM_THREADS` on, which the Makefile
  also sets).
- **distribution.yml**: `uses: …@v2.0-cyanoptera`, `duckdb_version: v2.0.1`, `ci_tools_version: v2.0-cyanoptera`.
- **The test-only extensions**, as duckdb's tree pins them at v2.0.1 (`check_extension_pins.sh`): httpfs 77392a7 ->
  f71cfdb, postgres_scanner c0f5a3c -> 8b9d0bb, iceberg 4c0c087 -> f979b5b, avro 758fb60 -> 4176191 (with duckdb's
  patches, as before).
- **The wasm browser test**: DuckDB-wasm's shell on v2.0.1 (duckdb-wasm gh-pages 59400f4, "Web shell: DuckDB v2.0.1").
- **`ACL_COMMIT`**: duckdb-acl 7bf85ed (its #328, spec 185), on 8d78114.
- **The docs**: DuckDB 2.0's latest release (2.0.1) instead of exactly 2.0.0; the client packages for 2.0.1 (Python
  2.0.1, duckdb-go v2.20001.0, the Rust crate 1.20001.0, JDBC 2.0.1.0).

No tresor release is needed for community: duckdb/community-extensions#3830 builds the released v0.2.0 at its
`repo.ref` for v2.0.1 (its CI passed), and it ships once #3830 merges.

## Rule from now on

A new 2.0.x release moves tresor, duckdb-acl, acl-otel and hugr-node together, to the tag community builds for.

## What changed in duckdb that tresor meets

Changed, none in a way tresor meets - it builds at 8d78114 with no source change, as it built at the v2.0 branch's
4569c0a for mssql's acceptance (specs/050):
- `secret_storage.hpp` (`CatalogSetSecretStorage::store_lock`, `PersistentSecretFiles`) and `secret_manager.hpp`:
  not the interfaces tresor's storage overrides;
- `catalog.hpp`: a virtual `GetSchemasForScan` with a default;
- `secret.hpp`: the deserializer refuses a `redact_keys` that is not a list - tresor's typed round trip goes through
  `KeyValueSecret`, which always writes a list;
- `http_util.hpp`: unchanged. The PEG parser's API changed (`ParseResult`, `TokenizerBehavior`); tresor uses neither.

## Testing

Run locally at 8d78114 (2026-11-29): `test/sql/*` (63 assertions, 44 skipped as without a service); `test_attach.sh`
on the built-in client and on DuckDB's (1528 assertions each); the consumers with a Postgres (58); `smoke_load.sh`;
`check_extension_pins.sh`.

CI on the branch: every job green, the wasm build in DuckDB-wasm 2.0.1's shell, and `test_keycloak.sh` (136
assertions) with the actor against real duckdb-acl on 8d78114 (its spec 185); the Distribution build dispatched on the
branch passed on every platform. `ACL_COMMIT` then moved to duckdb-acl's merged commit 7bf85ed (#328).
The wasm browser test hung three times in CI (never locally) on its first statement, until GitHub cancelled the
job after 6 hours; `test/wasm/shell.mjs` now fails after 5 minutes without an answer and prints the page's log.
The next run passed.

The cause, found 2026-12-09 (it hung 3 times in 10 locally too): in DuckDB-wasm on v2.0.1 a `LOAD` by name or http(s)
URL also loads httpfs, whose load re-enters itself. `LOAD httpfs` fails with *already registered secret type "s3"*,
and another extension's `LOAD` - tresor's by URL, as the test did, or a plain `LOAD inet` - sometimes never answers.
Reported as duckdb-wasm#2352. A LOAD of bytes registered under an object URL's name, as `@hugr-lab/tresor-web` loads
tresor, loads no httpfs: `shell.mjs` now loads tresor that way and checks httpfs stays unloaded, which also tests the
page's own path (DuckDB-wasm's HTTP client, no httpfs). `web.md` warns a page that loads extensions by name or URL,
with the workaround: `LOAD httpfs` once first, its error ignored.
