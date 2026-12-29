# tresor — Development Guidelines

tresor is the DuckDB client of an **external secrets service**: `ATTACH 'tresor:<host>' AS corp`
logs in once through any OIDC provider and makes the secrets the caller's role may use part of
DuckDB's own secret lookup; the attached catalog is also the storage for `CREATE PERSISTENT SECRET …
IN corp` and the SQL surface for grants (an administrator's). The service is anything implementing the
open protocol `duckdb-secrets/1` — its normative text is **`website/docs/protocol.md`**.

Read **[specs/045-architecture-0.1/spec.md](specs/045-architecture-0.1/spec.md)** first (it supersedes
001). Deeper research lives in the local, gitignored `design/001-secrets-service/` (`RESEARCH.md` = the full design history,
revisions 1–10, with every verified duckdb seam; `extension-startup-autoload.md` = how loading by
ATTACH prefix works).

## Technology

- **Language**: C++17 (DuckDB extension standard).
- **Pins — DuckDB's v2.0 branch at its latest release (the `v2.0.1` tag, as community builds) at duckdb-acl's commit, bumped together with duckdb-acl, acl-otel and hugr-node.** On a
  server the three load into one DuckDB, and loadable extensions must match the host's duckdb
  exactly:

  | Piece | Where | Pin |
  | --- | --- | --- |
  | duckdb | submodule `duckdb/` | tag `v2.0.1` (8d78114), commit = duckdb-acl's (specs/052) |
  | extension-ci-tools | submodule `extension-ci-tools/` | branch `v2.0-cyanoptera` (c551a04), commit = duckdb-acl's |
  | duckdb-ext-common | submodule `duckdb-ext-common/` | tag `v0.23.0` (spec 026: ACLA 6, acl's audit contract, unused by tresor), over tag `v0.22.0` (spec 025: ACLC 6 - `SessionObserver::OnSessionRenewed`, specs/064), over tag `v0.21.0` (spec 024: the OIDC core's `CaTrust::BUNDLE_ONLY`, unused by tresor; contracts unchanged), over tag `v0.20.0` (spec 023: ACLC 5 - `Principal::actor`, `AclSessionView::statement`, TRSA 2 - the actor in tresor's audit, specs/061), over tag `v0.19.0` (keychain/ specs/012, service identities specs/013, the OIDC core's pluggable transport specs/020, its CA bundle specs/030, PKCE on the device flow specs/040, no built-in client in wasm specs/042, a client assertion's type specs/046, `contracts/secret_compute.hpp` specs/048, 050 - tresor provides it (the tag moved before any release to 046e1ed), `acl_connection.hpp` ACLC 3 - the statement's trace, specs/054, ACLC 4 - `user_context`, specs/056 (versions refuse each other: tresor, acl and acl-otel move together); `oidc/` unchanged from v0.16.0 to v0.20.0); `oidc_core.hpp` changed in v0.21.0, so duckdb-acl and tresor stay on one tag for hugr-node (its header check compares the shared `oidc/include/*` byte for byte); `acl_checkout.sh` checks the contract stamps match |
  | distribution | `.github/workflows/distribution.yml` | `@v2.0-cyanoptera`, `duckdb_version: v2.0.1` |
  | duckdb-acl (tests only) | `ACL_COMMIT` in `scripts/ci/acl_checkout.sh` | a duckdb-acl commit whose duckdb is ours |

- **Dependencies**: OpenSSL from vcpkg (`vcpkg.json`, static, as in duckdb-acl), for the OIDC core
  (duckdb-ext-common `oidc/`, compiled in as `duckdb::tresor::oidc` with `DUCKDB_EXT_COMMON_OIDC_TLS=1`, natively; not in wasm),
  which is tresor's HTTP transport (the IdP's flows and the service's API, specs/002) unless
  `tresor_http_client = 'duckdb'` puts DuckDB's HTTPUtil under it (specs/020; the only one in wasm).
- **Platforms**: Linux, macOS, Windows, wasm. wasm (specs/020, 042: `make wasm_eh`, no `GEN=ninja`, emsdk 6.0.9 as
  extension-ci-tools, `OVERRIDE_GIT_DESCRIBE=v2.0.1` locally) has no built-in client - no OpenSSL, sockets or threads
  of its own - and runs on DuckDB's HTTP client with the page's login (`tresor_web_login`, or its token:
  `tresor_web_token`, specs/043); CI LOADs it in DuckDB-wasm's own shell in Chromium (`scripts/ci/test_wasm.sh`).
  `make wasm_threads` turns on `USE_WASM_THREADS` (the Makefile, specs/044): shared memory, or no threads build loads it.

## Project structure

```text
src/                        # the extension: the tresor ATTACH type, tresor_version(); tresor_actor = acting for acl sessions
tresor_sources.cmake        # what tresor compiles and links (TRESOR_SOURCES, tresor_configure_targets) - for
                            #   CMakeLists.txt and for an extension that builds tresor in (TRESOR_EMBEDDED, specs/024)
duckdb-ext-common/          # submodule: shared contracts + hook bases; tresor OWNS hooks/ (it is the
                            #   first consumer) and contracts/tresor_*.hpp there (charter R6)
server/                     # the reference duckdb-secrets/1 server (Go module) + the Keycloak test realm
website/                    # docs (docusaurus); docs/protocol.md is the specification
web/                        # @hugr-lab/tresor-web: attachTresor for a page's DuckDB-wasm (specs/020)
test/sql/                   # sqllogictests; attach/ needs the fake service; consumers/ the consumer extensions (specs/033)
test/fake/                  # fake duckdb-secrets service + IdP (Python stdlib) and the fake browser
test/extension/acl_stub/    # test-only extension: duckdb-acl's side of acl_connection.hpp (specs/008)
test/extension/tresor_embedder/  # test-only extension that builds tresor in, as hugr-node does (specs/024)
test/extension/typed_secret_stub/  # test-only extension: secret types of their own classes, as bigquery's (specs/032)
test/extension/compute_consumer/   # test-only extension: a secret_compute consumer that knows nothing of tresor (specs/048)
test/data/mint/             # mssql-extension's public unwrap vectors, test-only keys (specs/048, the reference server)
test/wasm/                  # the wasm build in DuckDB-wasm's shell, in Chromium (shell.mjs, playwright; specs/042)
test/acl/actor.sql          # the actor against real duckdb-acl (test_keycloak.sh, TRESOR_ACL_EXTENSION)
test/keycloak/browser.py    # fills Keycloak's login form: the person's browser in the Keycloak tests
test/keycloak/device.py     # approves a device login at Keycloak (the link with the code, the login form)
scripts/ci/                 # smoke_load.sh, test_attach.sh, test_wasm.sh, wasm_imports.py, assert_ran.sh,
                            #   check_docs_links.py, check_extension_pins.sh, check_forward_decls.py
docs/extension-page/        # tresor's page on hugr-lab.com/extensions, shown from the latest release's tag
specs/                      # one lightweight spec per feature (see specs/README.md)
design/                     # LOCAL, gitignored research
```

## Commands

```sh
git submodule update --init --recursive
make vcpkg-setup                            # once (or VCPKG_TOOLCHAIN_PATH=<an existing vcpkg>/scripts/buildsystems/vcpkg.cmake)
TRESOR_TEST_HTTPFS=1 GEN=ninja make         # release: duckdb (2.0) + tresor (+ httpfs for the tests)
TRESOR_TEST_HTTPFS=1 build/release/test/unittest 'test/sql/*'   # sqllogictests (attach/* skip without TRESOR_TEST_PORT)
TRESOR_TEST_HTTPFS=1 scripts/ci/test_attach.sh                  # attach/login tests against test/fake/fake_service.py
TRESOR_HTTP_CLIENT=duckdb scripts/ci/test_attach.sh   # the same on DuckDB's HTTP client (httpfs), as wasm has
OVERRIDE_GIT_DESCRIBE=v2.0.1 make wasm_eh   # with emsdk 6.0.9 active; then (npm ci + npx playwright install chromium in test/wasm):
scripts/ci/test_wasm.sh                     # DuckDB-wasm's shell LOADs it in Chromium, against the fake service (specs/042)
TRESOR_TEST_HTTPFS=1 TRESOR_TEST_CONSUMERS=1 GEN=ninja make     # + postgres_scanner, iceberg, avro (specs/033)
docker run -d -e POSTGRES_USER=tresor_pg -e POSTGRES_PASSWORD=pg-s3cret -p 127.0.0.1:55433:5432 postgres:17-alpine
TRESOR_TEST_CONSUMERS=1 TRESOR_TEST_PG_PORT=55433 scripts/ci/test_attach.sh "" 'test/sql/consumers/*'
scripts/ci/check_extension_pins.sh          # httpfs/postgres_scanner/iceberg/avro GIT_TAGs = duckdb's (needs duckdb/)
scripts/ci/test_keycloak.sh                 # server/ + Keycloak (docker): test/sql/conformance, test/sql/reference_server
(cd server && GOWORK=off go test ./...)     # the reference server (GOWORK=off: a parent go.work may exist locally)
scripts/ci/smoke_load.sh                    # out of tree: explicit LOAD, and ATTACH 'tresor:...' loading it alone
find src \( -name '*.cpp' -o -name '*.hpp' \) | xargs clang-format -i      # pin: clang_format==11.0.1
cd website && npm ci && npx docusaurus build                               # docs (onBrokenLinks: throw)
cd web && npm ci && npm test                                               # the web helper (needs the duckdb submodule)
```

**Test-runner rules.** tresor is never statically linked (duckdb links only what
`duckdb_extension_statically_link()` or `STATICALLY_LINK_EXTENSIONS` names), on purpose: the test shell
must not contain it, or no test could prove that `ATTACH 'tresor:…'` loads the installed extension. So
`require tresor` does not work — load by build path
(`LOAD '{BUILD_DIRECTORY}/extension/tresor/tresor.duckdb_extension'`), or
`INSTALL tresor FROM '{BUILD_DIRECTORY}/repository'` into `SET extension_directories = [...]`
(`extension_directory` is deprecated on 2.0). In gate tests set `autoload_known_extensions = false`.
A script that reads the duckdb CLI's output passes `-no-agent`: under an AI agent (`CLAUDECODE`) the 2.0 CLI
changes its output format.
With `TRESOR_TEST_HTTPFS=1` (as CI builds) the test build also links **httpfs** (`extension_config.cmake`,
at the commit duckdb's 2.0 tree pins in `duckdb/.github/config/extensions/httpfs.cmake`; move both with
the duckdb pin): the s3/gcs/r2/aws types and the real `REFRESH auto` path (specs/006). Opt-in, so the
distribution build never compiles it; tresor itself does not depend on it. Without it `refresh.test`
skips (`require httpfs`), which CI forbids. `TRESOR_TEST_CONSUMERS=1` (with `TRESOR_TEST_HTTPFS=1`, specs/033) adds
the consumers: **postgres_scanner** (built, never linked - libpq goes into its loadable extension only; loaded by build
path), **iceberg** and **avro** (linked), at the commits and patches duckdb's tree pins in
`duckdb/.github/config/extensions/{postgres_scanner,iceberg,avro}.cmake` - move them with the duckdb pin too
(`scripts/ci/check_extension_pins.sh`, in Lint, checks every `GIT_TAG` against duckdb's). Their vcpkg dependencies
come only with the flag (the merged manifest); `test/sql/consumers/*` runs in CI's consumers job with a Postgres
(`TRESOR_TEST_PG_PORT`, login `tresor_pg` / `pg-s3cret`). The same `TRESOR_TEST_HTTPFS` flag links **acl_stub**
(`test/extension/acl_stub`, specs/008): duckdb-acl's side of `acl_connection.hpp` (`acl_stub_open`,
`acl_stub_close`, `SET acl_stub_session`) for the actor tests, and builds (never links) **tresor_embedder**
(`test/extension/tresor_embedder`, specs/024): tresor built into another extension through `tresor_sources.cmake`
and `LoadTresorCore`, as hugr-node's `hugr_node` does - `test/sql/embedded.test` and `test/sql/attach/embedded.test`,
which `require-env TRESOR_TEST_HTTPFS` (set it when running the suites too). Real duckdb-acl: `scripts/ci/acl_checkout.sh
_acl`, then build with `TRESOR_TEST_ACL_DIR=$PWD/_acl ACL_NO_FLIGHT=1 ACL_NO_QUACK_EMBED=1` (acl not linked,
lean, against our duckdb); `test_keycloak.sh` then also runs `test/acl/actor.sql`. CI does both. Tests that need a service
`require-env TRESOR_TEST_PORT` and run through `scripts/ci/test_attach.sh` (the fake speaks http on
loopback, so they ATTACH with `INSECURE_HTTP true`; `BROWSER` is the fake browser).

## Code style

DuckDB's conventions: tabs, ≤120 columns, `idx_t`, `unique_ptr`/`optional_ptr`/`reference`, no raw
pointers, braces always, short comments. 2.0 API drift to expect: `ScalarFunction(Identifier(name), …)`,
`Vector::Reference(value, count_t(n))`. Prefer sqllogictest; every feature lands with tests.

## Key rules

- **The ATTACH path has no scheme** (`tresor:host[:port][/base]`, https implied): an `https://` path
  makes duckdb require httpfs and force READ_ONLY before it looks at the type. A test pins this.
- **Never** write secret material to disk, log or emit material / tokens / session handles /
  delegation grant ids, or send an IdP token to anyone but its audience. Two exceptions. `EXCHANGE 'none'`
  (specs/063, the owner's decision of 2026-12-22): a session's own token, for the nodes' audience, goes to the attached
  service, only when the operator writes it with `EXCHANGE_AUDIENCE`. And (specs/012, the owner's decision of
  2026-09-24) a **person's refresh token** is kept in the **OS credential store** (duckdb-ext-common `keychain/`). It is never kept in a file, and never with an
  access token, a grant or material. Tests never touch that store (`TRESOR_KEYCHAIN=memory` in the
  test scripts).
- **Login directly with the IdP**, never through the secrets service.
- **Admins manage, roles use** (specs/009): only administrators create secrets and grant `use`, to
  roles and groups; an admin role implies no `use`. An administrator may be scoped by secret type, never by
  name, and then grants nothing; a service may give `use` by its own rules, which are not grants (specs/057:
  `permissions.create` `{"types": [...]}`). **Under a delegation grant** the user's own grants apply
  (specs/059: never the server's, never its bare identity), and management passes on only for a user
  who is an admin, as the service's policy allows. On a duckdb-acl node (specs/056) the grant serves
  management and the lookups of acl's user context (`user_context`, ACLC 4) in a catalog acting for sessions;
  every other lookup of a session's statement is the node's, gated by acl. A session a service's pool acts in
  (`principal.actor`, specs/061) serves nothing across statements (views by acl's statement id) and fails closed in
  the user's context.
- **The protocol page is normative**: a change to requests/responses is a change to
  `website/docs/protocol.md`, in the same PR.
- **Audit**: tresor's own hook (`duckdb-ext-common/contracts/tresor_audit.hpp` on `hooks/`),
  independent of acl; stamped contract, bump on any layout change.

## Working process — per-feature specs

One lightweight spec per feature under `specs/` (see [specs/README.md](specs/README.md)): write it
from `specs/TEMPLATE.md` before or alongside the work, keep it current, supersede instead of
rewriting. Changes spanning duckdb-ext-common / duckdb-acl / acl-otel are specced in each repository.
Do not commit `design/`; do not push without being asked. Contributions: the DCO check
(`.github/workflows/dco.yml`, `CONTRIBUTING.md`) fails an outside PR whose commits lack `Signed-off-by`; the
maintainer's and bots' PRs are exempt.

## Documentation for users

Which text to update and when (docs site, changelog, the page on hugr-lab.com/extensions) is in the skill
`extension-docs:extension-docs`. Use it before a pull request that changes what users see and before a release. If you do
not have it, ask the user to install it:
`claude plugin marketplace add hugr-lab/extensions && claude plugin install extension-docs@hugr-lab`

## Reference repos (local)

- `~/projects/hugr-lab/duckdb-ext-common` — the charter (specs/001) for contracts and hooks.
- `~/projects/hugr-lab/duckdb-acl` — the OIDC core (spec 060), JWT verification (007/023), the audit
  contract (069), sessions/doors — the server side tresor delegates through.
- `~/projects/hugr-lab/acl-otel` — the audit consumer tresor's hook feeds.
- `~/projects/hugr-lab/mssql-extension` — Azure credential sources (`src/azure/`).
- `~/projects/hugr-lab/mssql-ducklake` — build/CI/docs conventions this repo follows.
