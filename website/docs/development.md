---
sidebar_position: 7
title: Development
---

# Development

## Build and test

```bash
git clone --recurse-submodules https://github.com/hugr-lab/tresor.git
cd tresor
make vcpkg-setup                            # once: vcpkg builds OpenSSL (or set VCPKG_TOOLCHAIN_PATH)
GEN=ninja make                              # duckdb (2.0.1) + tresor
build/release/test/unittest 'test/sql/*'    # sqllogictests (the attach tests skip without the fake)
scripts/ci/test_attach.sh                   # the attach tests, against a fake service + IdP
scripts/ci/smoke_load.sh                    # the artifact, used out of tree, loaded by ATTACH alone
scripts/ci/test_keycloak.sh                 # the reference server + Keycloak (docker, go): conformance
(cd server && GOWORK=off go test ./...)     # the reference server's own tests
```

`scripts/ci/test_attach.sh` starts `test/fake/fake_service.py` (Python standard library: a fake
duckdb-secrets service and identity provider on a loopback port), passes the port to the tests as
`TRESOR_TEST_PORT`, and sets `BROWSER` to a script that plays the person's browser.

`TRESOR_TEST_HTTPFS=1` (as CI builds) also builds the test-only extensions: httpfs (the s3 types and
`REFRESH auto`), stubs of duckdb-acl's sessions and of a typed secret, and an extension that builds
tresor in. `TRESOR_TEST_CONSUMERS=1` on top adds postgres_scanner, iceberg and avro, for the tests that
the right secret reaches them (`test/sql/consumers/`), which also need a real Postgres
(`TRESOR_TEST_PG_PORT`) and run through `scripts/ci/test_attach.sh "" 'test/sql/consumers/*'`. Without the
flags those tests skip. The
distribution build compiles none of them.

tresor is never statically linked: the test shell does not contain it, so a test can prove that an
`ATTACH 'tresor:…'` loads the installed extension by itself. Tests load it by build path
(`LOAD '{BUILD_DIRECTORY}/extension/tresor/tresor.duckdb_extension'`) or install it from the
build's local repository.

## wasm and the web helper

The wasm builds use emscripten 6.0.9, as DuckDB's extension-ci-tools does. They take no `GEN=ninja`, and
need DuckDB's version stamp (a shallow submodule has no tag, and DuckDB-wasm refuses an extension stamped
otherwise):

```bash
source <emsdk>/emsdk_env.sh                 # emsdk 6.0.9 active
OVERRIDE_GIT_DESCRIBE=v2.0.1 make wasm_eh   # also wasm_mvp, wasm_threads (shared memory, specs/044)
(cd test/wasm && npm ci && npx playwright install chromium)   # once
scripts/ci/test_wasm.sh                     # DuckDB-wasm's own shell LOADs it in Chromium, against the fake
(cd web && npm ci && npm test)              # the page's helper @hugr-lab/tresor-web (needs the duckdb submodule)
```

The wasm and native builds share `build/extension_configuration`: delete it when switching between
`make wasm_*` and `GEN=ninja make`.

## Building tresor into another extension

An extension can carry tresor inside itself instead of loading it, as hugr-node's `hugr_node` does
(specs/024). Its CMake sets `TRESOR_EMBEDDED` and includes `tresor_sources.cmake`, which defines
`TRESOR_SOURCES`, the include directories and OpenSSL:

```cmake
set(TRESOR_EMBEDDED ON)
include(<tresor>/tresor_sources.cmake)
build_static_extension(my_ext src/my_ext.cpp ${TRESOR_SOURCES})
build_loadable_extension(my_ext " " src/my_ext.cpp ${TRESOR_SOURCES})
tresor_configure_targets(my_ext_extension my_ext_loadable_extension)
```

Its own entry point calls `duckdb::LoadTresorCore(loader)` (`tresor_extension.hpp`). tresor's entry
point is not compiled then, and `tresor_version()` still answers tresor's version.
`test/extension/tresor_embedder/` is the tested example. Built beside duckdb-acl in one image, both must
carry the same duckdb-ext-common headers: the build refuses otherwise.

## Pins

tresor is built for DuckDB's **v2.0 branch** at its latest release (**2.0.1**, the `v2.0.1` tag), as the community
repository builds, at the same duckdb commit as
[duckdb-acl](https://github.com/hugr-lab/duckdb-acl) and acl-otel: on a server the three load into
one DuckDB, and loadable extensions must match the host's duckdb exactly. Bump the pins together.
The test-only extensions stay at the commits duckdb's own tree pins
(`scripts/ci/check_extension_pins.sh`).

## Repository layout

| Path | What |
| --- | --- |
| `src/` | the extension |
| `duckdb-ext-common/` | submodule: shared contracts and hook bases (the audit hook tresor publishes lives there) |
| `server/` | the [reference server](./reference-server.md) (Go), with the Keycloak realm its tests import |
| `website/` | this site; the [protocol](./protocol.md) page is the specification |
| `web/` | `@hugr-lab/tresor-web`, the page's helper ([In a web application](./web.md)) |
| `test/` | sqllogictests, the fake service and identity provider, the test-only extensions |
| `specs/` | one lightweight spec per feature |

## Docs

```bash
cd website && npm ci && npx docusaurus start
```
