# Specs

One **lightweight spec per change** — deliberately not full spec-kit: no plan/tasks machinery, just a
short, honest document so decisions are written down and reviewable.

## Process

1. Before (or alongside) a change, create `specs/NNN-slug/spec.md` from `TEMPLATE.md` (`NNN` = next
   zero-padded number, `slug` = short kebab-case).
2. A change that spans repositories (duckdb-ext-common, duckdb-acl, acl-otel) is specced on both sides,
   each part in its own repository, each referencing the other.
3. Keep the spec current; set `Status: implemented` when it lands; reference it in the commit/PR.
4. Supersede, don't rewrite: a reversed decision gets a new spec, the old one `superseded by NNN`.

Research and thinking-out-loud live in the local, gitignored `design/` folder.

## Index

| Spec | Title | Status |
| --- | --- | --- |
| [001](001-architecture/spec.md) | attach a secrets service, one OIDC login, role-based secrets | superseded by 045 |
| [002](002-attach-login/spec.md) | attach — discovery, one OIDC login (people and services), `corp.whoami()` | implemented |
| [003](003-reference-server/spec.md) | the reference server — duckdb-secrets/1 in Go, Keycloak end to end, the conformance suite | implemented |
| [004](004-secret-storage/spec.md) | the secret storage — the service's secrets in DuckDB's lookup, `corp.secrets()` | implemented |
| [005](005-writes-grants/spec.md) | writes — `CREATE / DROP PERSISTENT SECRET … IN corp`, annotations, grants | implemented |
| [006](006-dynamic-refresh/spec.md) | dynamic secrets — the `tresor` provider behind httpfs's `REFRESH auto` | implemented |
| [007](007-delegation-rules/spec.md) | delegation — rules, grants, acting for a user (the service side and the rules' SQL) | superseded by 009 |
| [008](008-delegation-actor/spec.md) | tresor as the actor — a duckdb-acl session's secrets are its user's (exchange, grant, revoke) | implemented |
| [009](009-permissions-v2/spec.md) | permissions, simply — admins manage, roles use, a grant acts with the server's own rights | implemented (amended by 059: the user's own) |
| [010](010-token-for-caller/spec.md) | a token for the caller — secrets the service mints per caller, a session's user included | implemented |
| [011](011-audit/spec.md) | audit and traces — what tresor did, for DuckDB's log and for OpenTelemetry (`TRSA` 1) | implemented |
| [012](012-keychain-sso/spec.md) | one login for a person — the refresh token in the OS keychain, per service | implemented |
| [013](013-service-identities/spec.md) | a service logs in without a shared secret — private_key_jwt, federated assertions, Azure managed identity; Auth0's audience | implemented |
| [014](014-repin-head/spec.md) | re-pin duckdb to the head of v2.0-cyanoptera - typed kwargs, no more DONT_LINK | implemented |
| [015](015-late-acting/spec.md) | a node's bootstrap - `act_for_sessions()` on a live catalog, a managed identity as the federated assertion | implemented |
| [016](016-names-and-errors/spec.md) | what a service may refuse in a name; `service_error` (500), an error that is not "try later" | implemented |
| [017](017-release-prep/spec.md) | the first release - what is ready, the checklist for DuckDB 2.0 | accepted |
| [018](018-variables/spec.md) | variables - named strings a service holds, an optional part of the protocol | implemented |
| [019](019-repin-eb0d9df/spec.md) | re-pin duckdb to eb0d9df - the CLI's agent mode, duckdb-acl's issuers | implemented |
| [020](020-wasm/spec.md) | tresor in a web application - DuckDB-wasm, the page's login, `attachTresor` | tresor's side implemented |
| [021](021-repin-4fbae43/spec.md) | re-pin duckdb to 4fbae43 - with duckdb-acl and acl-otel | implemented |
| [022](022-clangcl-gf/spec.md) | /GF- for clang-cl on Windows - MSVC-built ports and pooled literals | implemented |
| [023](023-repin-bba7360/spec.md) | re-pin duckdb to bba7360 - with duckdb-acl and acl-otel | implemented |
| [024](024-embedding/spec.md) | tresor built into another extension - `tresor_sources.cmake`, `LoadTresorCore` (hugr-node) | implemented |
| [025](025-login-from-anywhere/spec.md) | a person logs in from any client - tresor_login, logoff that detaches, switching identity | implemented |
| [026](026-pipelines/spec.md) | pipelines - a service identity, never a person's login; the docs page per executor, dbt-duckdb | implemented |
| [027](027-live-pipelines/spec.md) | live checks of a pipeline's login - Kubernetes, Keycloak, Entra; the `tresor-live` image | implemented |
| [028](028-repin-f702a1f/spec.md) | re-pin duckdb to f702a1f - with duckdb-acl | implemented |
| [029](029-dynamic-params/spec.md) | dynamic parameters - any type, any parameter generated per caller; the services' `mint+` syntax (exchange, claim) | implemented |
| [030](030-ca-bundle/spec.md) | DuckDB's `ca_cert_file` for tresor's built-in client, beside the system's roots | implemented |
| [031](031-repin-7304f7b/spec.md) | re-pin duckdb to 7304f7b - with duckdb-acl | implemented |
| [032](032-typed-secrets/spec.md) | a served secret of its type's own class (BigQuery) - through the type's deserializer | implemented |
| [033](033-consumer-tests/spec.md) | the right secret reaches the extension - httpfs, postgres_scanner, iceberg use what tresor serves | implemented |
| [034](034-repin-f8f3f4d/spec.md) | re-pin duckdb to f8f3f4d - with duckdb-acl | implemented |
| [035](035-release-readiness/spec.md) | release readiness - specs 018-034 checked against the first release, the checklist current | implemented |
| [036](036-external-access/spec.md) | DuckDB's sandbox stops tresor's own requests - `enable_external_access` on either client | implemented |
| [037](037-variable-expiry/spec.md) | a variable's value with an expiry - a generated token into a DuckDB setting (MotherDuck) | implemented |
| [038](038-repin-v2.0.0/spec.md) | re-pin to DuckDB v2.0.0 - the release tag, with duckdb-acl | implemented |
| [039](039-release-0.1.0/spec.md) | the first release - tresor 0.1.0 for DuckDB 2.0.0, the protocol's version 1 | accepted |
| [040](040-device-pkce/spec.md) | a person's device login at a Keycloak that enforces PKCE (duckdb-ext-common spec 017) | implemented |
| [041](041-whoami-name/spec.md) | whoami names the person - an optional `name`, for people to read | implemented |
| [042](042-wasm-build/spec.md) | the wasm build that loads - no OpenSSL, no sockets; proven in DuckDB-wasm's shell | implemented |
| [043](043-page-token/spec.md) | the application's own login - its access token handed over (`tresor_web_token`), no second login | implemented |
| [044](044-wasm-threads-memory/spec.md) | wasm_threads that a threads DuckDB-wasm can load - shared memory (`USE_WASM_THREADS`) | implemented |
| [045](045-architecture-0.1/spec.md) | the architecture as of 0.1 - what tresor is after specs 002-044 | accepted |
| [046](046-spiffe-node-identity/spec.md) | a node proves itself with SPIFFE - a JWT-SVID as its federated assertion (a spike) | implemented |
| [047](047-token-file/spec.md) | TOKEN_FILE - the service's bearer token from a file a platform rotates (SPIFFE path B) | implemented |
| [048](048-mint-input/spec.md) | a computed parameter - a value the service computes from the caller's bytes (a backup key's unwrap), behind a storage-neutral contract; public params in descriptors | implemented (amended by 050: no public params) |
| [049](049-release-0.2.0/spec.md) | tresor 0.2.0 - computed parameters, SPIFFE, TOKEN_FILE, for DuckDB 2.0.0 | withdrawn (superseded by 051) |
| [050](050-unwrap-all-versions/spec.md) | `unwrap` for every SQL Server backup - PKCS#1 v1.5, RSA 1024, EKM keys; a service that knows no types | implemented |
| [051](051-release-0.2.0/spec.md) | tresor 0.2.0 - computed parameters for every SQL Server backup, SPIFFE, TOKEN_FILE | released |
| [052](052-repin-v2.0.1/spec.md) | re-pin to DuckDB v2.0.1 - the v2.0 branch's latest release, as community builds | implemented |
| [053](053-compute-kinds/spec.md) | one kind for each failure of a computed parameter - an interrupt `UNAVAILABLE`, a login that is over `DENIED` | implemented |
| [054](054-statement-trace/spec.md) | the node's own calls in the statement's trace - acl's published trace for every caller (duckdb-acl spec 204, ACLC 3) | implemented |
| [055](055-correlation-id/spec.md) | the statement's correlation id on the wire - `X-Correlation-Id`, a second optional trace header | implemented |
| [056](056-user-context/spec.md) | delegation only in acl's user context - the node's secrets on every other connection (duckdb-acl spec 207, ACLC 4) | implemented (amended by 059) |
| [057](057-scoped-admin-types/spec.md) | administrators scoped by secret type - `permissions.create` `{"types": [...]}`, no `grant`; and `use` a service gives by its own rules | implemented (amended by 059) |
| [058](058-release-0.3.0/spec.md) | tresor 0.3.0 - acl's user context, type-scoped administrators, the statement's correlation id | released |
| [059](059-delegated-use-user/spec.md) | under a delegation grant `use` is the user's own - never the server's (the protocol's Delegation) | implemented |
| [060](060-mint-sign/spec.md) | `sign` - a computed parameter that signs with a key the service holds, by the secret's algorithm; keys the service makes (protocol text) | implemented (tresor-server 0.11.0; amended: the RSA key size in the name) |
| [061](061-acting-sessions/spec.md) | a session a pool acts in (duckdb-acl spec 223) - delegation as the user's, nothing served across statements, the pool named in the audit (TRSA 2) | implemented |
| [062](062-release-0.3.1/spec.md) | tresor 0.3.1 - a session a service's pool acts in (specs/061); the first in community since 0.2.0 | released |
| [063](063-session-token-as-is/spec.md) | acting for sessions with the session's own token (`EXCHANGE 'none'`) - for a service that takes the nodes' audience; a managed identity can act | implemented |
| [064](064-session-renewed/spec.md) | a session's renewed token - a new grant replaces the old one, and a session whose grant is over is told so (duckdb-acl spec 229, ACLC 6) | implemented |
| [065](065-grants-for-services/spec.md) | a delegation grant for a service's session, as for a person's | implemented |
| [066](066-release-0.3.2/spec.md) | tresor 0.3.2 - acting for sessions with the session's own token, renewed tokens, a service's session (specs/063-065) | released |
| [067](067-memory/spec.md) | memory - duckdb's allocator instead of the extension's copy, tresor's caches counted in duckdb's pool | implemented |
| [068](068-release-0.3.3/spec.md) | tresor 0.3.3 - memory: duckdb's allocator, the caches counted in its pool (specs/067) | accepted |
