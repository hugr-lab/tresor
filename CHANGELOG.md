# Changelog

All notable changes to tresor are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Each entry names the spec it comes from
(`specs/NNN`).

## [Unreleased]

### Changed

- `tresor_secret_param` redacts the parameters that the secret's `redact_keys` name, and no others: the fixed list of
  names tresor added is gone. `duckdb_secrets()` shows no parameters of tresor's secrets, as before.

## [0.3.3] - 2026-12-28

For DuckDB v2.0.1. On a duckdb-acl node it needs what 0.3.2 does: the `acl_connection` contract 6.

### Added

- Docs: installing from our own extension repository (`INSTALL tresor FROM hugr`), where release candidates are.

### Changed

- What tresor keeps in memory (lists of secrets, material, variables, computed values, audit events waiting for a sink)
  is counted in DuckDB's buffer pool: `duckdb_memory()` shows it under `EXTENSION`, and it is part of `memory_limit`
  (specs/067).
- tresor allocates from the allocator of the DuckDB that loaded it. On Linux it used a second jemalloc of its own.

### Fixed

- An expired variable's value leaves memory when another variable is fetched, not only when it is read again.

## [0.3.2] - 2026-12-22

For DuckDB v2.0.1. On a duckdb-acl node it needs duckdb-acl with the `acl_connection` contract 6 (duckdb-ext-common
v0.22.0, duckdb-acl e6b2ff5 or later) and an acl-otel built for it (acl-otel #69); an acl on contract 5 refuses it.
Neither is in the community repository: they reach a node, with tresor, through hugr-node.

### Added

- **`EXCHANGE 'none'`** (specs/063), beside `token_exchange` and `on_behalf_of`, at `ATTACH` and
  `act_for_sessions()`: a node acting for duckdb-acl's sessions sends a session's own token to the service instead of
  exchanging it first, for a service configured to take tokens for the nodes' audience. `EXCHANGE_AUDIENCE` is
  required: a token that does not name it, or is of another issuer, is not sent. A `managed_identity` login can act
  this way too. The protocol's subject token may be for the servers that act for people.

- **A session's renewed token** (specs/064, duckdb-acl spec 229): when an acl session's client comes with a newer token,
  a node acting for sessions makes a new delegation grant with it and revokes the old one, so a user's secrets last as
  long as the session. A session whose grant had ended gets them back. The audit's `session_grant` has the detail
  `renewed`. Needs duckdb-acl with the `acl_connection` contract 6.

### Changed

- **A service can be a delegation grant's subject** (specs/065), as a person is: an ETL job that opens a session on a
  node uses the secrets granted to it there. The protocol said a person's token only, and the reference server answered
  `422`. The extension is unchanged.
- **A session whose grant is over is told so** (specs/064): in the user's context every lookup fails with "connect
  again" once the grant expired or the service refused it. It was "no match", and DuckDB went on to another storage's
  secret or read without one.
- A service that answers 401 to a session's token when a grant is asked for (specs/063): the session's calls and the
  audit give the service's reason (`unauthenticated`), not a general failure (`transport`). A token the service quotes
  is redacted.
- **duckdb-ext-common v0.22.0**: the `acl_connection` contract is 6 (its spec 025), so a duckdb-acl or acl-otel built for
  contract 5 and this tresor refuse each other. The shared OIDC core can trust a CA bundle without the system's roots
  (its spec 024); tresor does not use it: `CA_BUNDLE` is still trusted beside them. An extension that builds tresor in
  together with duckdb-acl needs both on this tag.

## [0.3.1] - 2026-12-19

For DuckDB v2.0.1. The first version in the community repository since 0.2.0: 0.3.0's build there failed at
windows_arm64's ccache setup (community-extensions #3959) and was never published. On a duckdb-acl node it needs
duckdb-acl with the `acl_connection` contract 5 (duckdb-ext-common v0.20.0, duckdb-acl 83ba6e2 or later) and an
audit consumer built for `tresor_audit` 2 (acl-otel's spec 033, acl-otel #67); an acl on contract 4 refuses it.
Neither is in the community repository: they reach a node, with tresor, through hugr-node.

### Added

- **A session a service's pool acts in** (specs/061, duckdb-acl spec 223): acl's record of a pool's user - a session
  whose principal names the pool as its actor (duckdb-ext-common spec 023).
  - Delegation is as for the user's own session: the token is exchanged at the record's open, the grant serves the
    user's context and the user's management, and it is revoked at the end. A record ends at its token's `exp`, and
    the user's next call opens a new one with a new grant.
  - **Nothing is served across statements.** Its list, material, variables and reusable computed values are the
    statement's (acl's statement id, ACLC 5), fetched once within it and never served to the next one. The next
    statement drops them, and the record's end drops the last statement's. The record's end, a refused grant and a
    logoff stop the serving at once.
  - **Fails closed** in the user's context: a lookup tresor cannot answer (the service unreachable, a refused or
    failed grant, an ended record) is an error, never "no match" that would let DuckDB take the node's own secret.
  - The audit names the pool: `TresorAuditEvent::actor` / `actor_session` (TRSA 2), on `session_grant` events too,
    and the `tresor` log type's `actor` and `actor_session` columns.

- **The protocol's `sign`** (specs/060): a computed parameter's second operation, for whatever the caller signs.
  - The secret names the algorithm from an open registry: RSA PKCS#1 v1.5 and PSS (2048/3072/4096 bits, in the name),
    ECDSA P-256/P-384 (DER), Ed25519, ML-DSA and SLH-DSA, pure or prehashed.
  - The secret lists its keys in `public_keys`, and the context's `key` chooses one. The private key never leaves the
    service, which verifies each signature before it answers.
  - **Keys the service makes** (`mint+sign://generate`): the key is made where the service keeps keys, so its private
    half never exists outside the service. `public_keys` is then generated from the key store, and `rotation_period`
    is handed to a store that rotates by itself. Deleting the secret destroys its keys, and no route exports one.
  - Protocol text only. tresor's client already sends any operation a reference names. The reference server does not
    serve `sign`. tresor-server serves it from 0.11.0: in its own store every algorithm but SLH-DSA and the `hash-`
    forms, which it refuses (`422`); other key stores serve fewer. From 0.11.1 it also keeps keys in Azure Key Vault,
    AWS KMS and Google Cloud KMS.

### Changed

- **duckdb-ext-common v0.20.0** (its spec 023; specs/061): `acl_connection` 5 (`Principal::actor`,
  `AclSessionView::statement`) and `tresor_audit` 2 (`actor`, `actor_session`). On a duckdb-acl node tresor needs an
  acl with the contract 5, and an audit consumer (acl-otel) built for `tresor_audit` 2 - the versions refuse each
  other.

## [0.3.0] - 2026-12-10

For DuckDB v2.0.1. On a duckdb-acl node it needs duckdb-acl with the `acl_connection` contract 4 (duckdb-ext-common
v0.19.0). tresor-server serves type-scoped administrators, use-by-type rules and `X-Correlation-Id` from 0.10.0,
and the user's own `use` under a delegation grant (specs/059) from 0.10.1 (0.10.0 applies the server's own).

### Added

- **The node's own calls in the statement's trace** (specs/054, duckdb-acl spec 204): work the node does as itself
  for a statement duckdb-acl decided - the secret and the grant of a native user's `CREATE USER` - sends the
  statement's `traceparent` to the service and carries it on tresor's events, as a session's statement already did.
- **`X-Correlation-Id`** (specs/055, the protocol's Tracing): the statement's correlation id goes to the service, with
  or without a `traceparent`, when it is 1-128 characters of `[A-Za-z0-9._:-]`. A service may keep it in its audit
  and never trusts it. The reference server allows it in CORS and logs it.
- **Administrators scoped by secret type** (specs/057, the protocol's Permissions):
  - A service may make an administrator one of some secret types only. It creates, replaces, annotates and deletes
    secrets of those types, and grants nothing.
  - `whoami`'s `permissions.create` is then `{"types": [...]}`, and `corp.whoami()` shows those types in
    `can_create`.
  - A service may keep references and computed parameters from such an administrator.
  - A service may give `use` by rules of its own (tresor-server: `use` on a secret type). The rule holds for every
    secret of the type, shows in a descriptor's `permissions`, and is not a grant.
  - Conformance files for a service with scoped administrators, gated on `TRESOR_SCOPED_ADMIN_*`.

### Changed

- **Under a delegation grant, `use` is the user's own** (specs/059, the protocol's Delegation): the service applies
  the grants and rules of the grant's user, as for their own login, never the server's. Management through a server
  is unchanged (an administrator's, as the service's policy lets the server pass it on). The reference server
  follows; tresor carries the grant as before. On a duckdb-acl node, acl's user context now reads the user's own
  secrets, and everything else stays the node's (specs/056). In any statement of a session, `corp.secrets()` and
  `corp.whoami()` (through the grant) show the user's, while a lookup outside the user's context reads the node's.
  The protocol stays version 1: delegation is optional, and its only client is a duckdb-acl node, which moves with
  its service.
- **On a duckdb-acl node, a session's lookups are the node's, except in acl's user context** (specs/056,
  duckdb-acl spec 207, `acl_connection` contract 4):
  - A lookup, a variable or a computed parameter in a session's statement goes through the session's delegation
    grant only where both hold: acl marks the connection the user's context (an `acl_user_call`, a reader granted
    `AS USER`), and the catalog acts for sessions (`ACT_FOR_SESSIONS`).
  - Everywhere else it is the node's, as for any client: a door's connection, DuckLake's data files, attached
    sources. A user is granted once, in acl, and native users and users of another identity provider read what acl
    lets them.
  - Management, `corp.whoami()` and `corp.secrets()` still go through the grant, or are refused.
  - **Security:** a catalog that does not act for sessions refused every lookup in a session's statement. Now it
    serves the node's secrets there, gated by acl's function categories, as the node's secrets already were for
    users with a grant.
  - Needs duckdb-ext-common v0.19.0. tresor, duckdb-acl and acl-otel move to it together.
- **DuckDB v2.0.1** (specs/052): the pins follow DuckDB's v2.0 branch at its latest release, as the community
  repository builds - duckdb 8d78114, extension-ci-tools `v2.0-cyanoptera`, the test-only extensions at 2.0.1's
  commits. duckdb-acl, acl-otel and hugr-node move to it with tresor (one DuckDB in a server).

### Removed

- **`permissions.create` as a list of name patterns** (specs/057): it was left from the protocol's first draft, and
  no service sends it since specs/009. `can_create` shows such a list as `[]`.

### Fixed

- **A computed parameter's failure kinds** (specs/053): a statement's interrupt that ends a wait inside tresor (a
  login, an acl session's grant) is `UNAVAILABLE`, no longer `FAILED` or `DENIED`; a login that is over is `DENIED`
  wherever the call meets it, no longer `FAILED` when the material's fetch does. A consumer such as mssql decides by
  the kind.

## [0.2.0] - 2026-11-29

### Added

- **Computed parameters** (specs/048, 050): the service computes a parameter's value from the caller's bytes, and the
  key it uses never leaves it. The first operation is `unwrap`, a SQL Server backup's key unwrapped by the private key
  of its certificate or asymmetric key, for every version from 2017 to 2025, RSA 1024 to 4096: for a key the service
  holds, RSA-OAEP with SHA-256, then PKCS#1 v1.5 with implicit rejection; for an EKM key in Azure Key Vault
  (tresor-server), RSA-OAEP with SHA-1 in the vault.
  - **The param holds the reference**: a computed param's value is the service's reference to the operation,
    `private_key = 'mint+unwrap://key/<name>'`. The service knows no consumer's secret types (no
    `mssql_backup_key`): a consumer chooses its secrets by scope and checks each one it fetches.
  - **The protocol** (additions to version 1): `capabilities.mint`, `POST /v1/secrets/{name}/mint` with
    `{param, operation, input, context}`, and the errors `422 invalid_input` and `429 rate_limited`, all advertised
    by `capabilities.mint`.
  - **The client**: another extension asks the secret's storage for the value through duckdb-ext-common's neutral
    contract `contracts/secret_compute.hpp` (v0.17.0, its spec 020: `IsComputed(value, operation)`), with no
    dependency on tresor; it is built for mssql-extension's encrypted backups (its spec 087). The answer is cached for
    the service's `cache_ttl` and audited as `mint`. Accepted end to end with mssql-extension on SQL Server 2019, 2022
    and 2025 backups through the reference server and tresor-server, and on EKM keys through tresor-server (2017
    wraps its key as 2019 does).
  - **The key secret**: `CREATE PERSISTENT SECRET … IN corp (TYPE tresor_unwrap_key, KEYS '<PEM>')`, a type of the
    service's own: never listed, never served, granted to nobody.
  - **SQL**: `corp.mint(secret, param, input [, context])`, a diagnostic gated by `allow_unredacted_secrets`.
  - **The audit**: the kind `mint` and the reason codes `invalid_input` and `rate_limited`.
  - **The reference server**: `unwrap` with its keys in a `tresor_unwrap_key` secret (`mint+unwrap://key/<name>`);
    `ref+` and KMS keys are tresor-server's.
  - **The production service**: tresor-server 0.9.0 serves them
    ([backup keys](https://hugr-lab.com/docs/tresor-server/backup-keys/)).
- **windows_arm64**: built and tested by the distribution workflow, and opted into in the community descriptor.
- **A SPIFFE workload's login** (specs/046): `ASSERTION_SOURCE 'spiffe'` with `ASSERTION_FILE` (the JWT-SVID
  spiffe-helper writes) and `SPIFFE_ID`. The SVID is checked before it is sent - its `sub`, its `aud` (the issuer,
  or `ASSERTION_AUDIENCE`), its expiry - and sent as `jwt-spiffe`, as Keycloak's SPIFFE client authentication
  takes it; **`ASSERTION_TYPE 'jwt-bearer'`** for an IdP that federates SPIRE as an OIDC issuer (Entra, Okta). By
  Örjan Lundberg (@oluies). duckdb-ext-common v0.16.0 (its spec 019, `ClientAuth::assertion_type`). A pipelines page
  section on SPIFFE (Keycloak, Entra); the spike in `examples/spiffe-spike`; a live check against SPIRE and Keycloak,
  `scripts/live/spiffe_keycloak.sh` (`/live/check.sh spiffe` in the image).
- **`TOKEN_FILE` on `FLOW 'token'`** (specs/047): the service's bearer token read from a file - at the login, before
  it expires and after a 401 - so a token the platform rotates is picked up. A JWT is sent only for the service's
  audience, from an issuer it lists, unexpired; with **`SPIFFE_ID`** the file holds a JWT-SVID, checked as specs/046
  checks one: the workload's login to a service that trusts SPIRE itself (tresor-server's spec 038, "path B").

### Changed

- **duckdb-ext-common v0.17.0** (046e1ed, from v0.15.0). Its v0.16.0 changed `oidc/include/oidc_core.hpp`, and
  v0.17.0 adds `contracts/secret_compute.hpp`: a build with tresor, duckdb-acl and acl-otel in one image (hugr-node)
  needs all three on v0.17.0 (046e1ed), whose shared headers it compares byte for byte.

### Fixed

- **A NULL option of a `tresor` secret** (`OAUTH_SCOPE NULL`, an unset `getenv(...)`) was stored as the string `'NULL'`
  and read so at login, while `CREATE SECRET` had treated it as not given; it is now not stored (specs/046).

### Security

- **The reference server** takes go-jose v4.1.7: CVE-2026-116587 (v4.1.6, a denial of service parsing JWKs with RSA
  keys) and the five advisories fixed in v4.1.7 (denials of service on JWS/JWE JSON serialization and on certificate
  verification, unprotected JWE headers overriding empty protected values, panics on an RSA JWK thumbprint and on JWT
  claim matching).

## [0.1.1] - 2026-10-25

The docs, reviewed before publishing; no change to the extension's code.

### Added

- **An SQL reference** (`reference`): every ATTACH option with its default, the `tresor` secret's options per
  `FLOW`, the settings and their environment defaults, every function with its columns, and the audit's columns,
  kinds, outcomes and reason codes.
- **In your application** (`embedding`, in the sidebar now): tresor from Python, Go, Rust, Java and .NET, and the
  application's own login; a JDBC example.
- **Development**: the wasm builds, the web helper's tests, and building tresor into another extension.

### Fixed

- The docs' sidebar lists every page (In your application, the SQL reference, the reference server); tresor-server
  in the navbar and footer, its docs linked where the pages describe what it implements (references, generated
  values, token exchange, variables).
- The protocol page's examples agree with its text: `capabilities.write` / `annotate` are informational, and
  whoami's `permissions.create` example is a boolean.
- The reference server's page: tresor-server is released; the conformance suite's requirements and variables.
- Smaller corrections: `LOGIN 'auto'` over SSH, `requestedAccessTokenVersion`, `FROM tresor_logoff()` throughout.
- The community-extensions descriptor: a fuller description, the website link, the version 0.1.1.

## [0.1.0] - 2026-10-22

The first release, with DuckDB 2.0.0. The protocol `duckdb-secrets/1` is version 1, normative from here on.

### Added

- **Attach a secrets service** with `ATTACH 'tresor:<host>' AS corp`. DuckDB loads the installed
  extension by the prefix. The ATTACH covers discovery, the login and the mount (specs/001, 002).
- **People log in** through the browser (authorization code with PKCE, loopback redirect) or the
  device flow (with PKCE where the issuer advertises it, as a Keycloak that enforces it needs), directly with the
  identity provider (specs/002, 040). `whoami` names the person: a `name` column (specs/041).
- **Services log in** with a `tresor` secret, by its `FLOW` (specs/002, 013, 015):
  - `client_credentials`: a client secret, or a private key (`private_key_jwt`, RS256/ES256, `x5t`);
  - `federated`: a token from a file, from GitHub Actions, or from the Azure managed identity;
  - `managed_identity`: Azure's, with no credential at all;
  - `token`: a token already held.
- **Auth0**: the discovery may ask clients to send `audience` (specs/013).
- **Generated variables**: a variable's value may carry an `expires_at` (a value the service generates per
  read, such as a MotherDuck token); tresor caches it until shortly before it (specs/037).
- **DuckDB's sandbox**: `enable_external_access = false` stops tresor's requests on either client unless
  `allowed_directories` / `allowed_paths` name their URL (specs/036).
- **Single sign-on**: a person's refresh token is kept in the OS credential store (macOS
  Keychain, Windows Credential Manager, the Secret Service), per service; `tresor_logoff()` (specs/012).
- **The service's secrets join DuckDB's lookup**: `corp.secrets()`, `corp.whoami()`, `which_secret`,
  material fetched on use and cached (specs/004).
- **Writes and grants**: `CREATE / DROP PERSISTENT SECRET … IN corp`, `annotate_secret`, `grants`,
  `grant_secret`, `revoke_secret`. Administrators manage; roles use (specs/005, 009).
- **Dynamic secrets**: a token minted for the caller, and httpfs's `REFRESH auto` through the
  `tresor` provider (specs/006, 010). Any parameter of any secret type may be generated per caller, the
  descriptor carrying the consumer's provider and every generated key in `redact_keys`; the reference server
  generates `mint+exchange://<audience>` (a token) and `mint+claim://<claim>` (a claim of the caller's token),
  `provider: token_exchange` staying an alias (specs/029).
- **A served secret is of its type's own class**: a type an extension registers with a class of its own
  (BigQuery's `BigquerySecret`) reaches the extension in that class, through the type's deserializer, as a
  secret read from a file would; tested with a stub type of its own class (specs/032).
- **Checked with the extensions that consume the secrets**: httpfs (s3, http), postgres_scanner and iceberg
  use what tresor serves - a request signed with the served key, a database login as the served user
  (specs/033).
- **Acting for duckdb-acl's sessions**:
  - `ACT_FOR_SESSIONS` at ATTACH, or `corp.act_for_sessions()` later;
  - a session's user token exchanged (RFC 8693 or Entra On-Behalf-Of) for a delegation grant,
    revoked when the session ends (specs/008, 015).
- **Variables**, optional in the protocol (`capabilities.variables`): named strings a service holds,
  read with `corp.variable(name[, fallback])`, listed with `corp.variables()`, managed with
  `set_variable` and its siblings. A value may be a reference the service resolves. Such a value is
  `sensitive` and is handled as secret material (specs/018).
- **Toward web applications** (DuckDB-wasm, specs/020): `tresor_http_client` (`builtin`, or `duckdb` -
  DuckDB's HTTP client, the only one in wasm), `tresor_web_login()` (a login the page made, handed over and
  remembered in memory), CORS in the protocol and the reference server (`cors_origins`), and the page's
  helper `@hugr-lab/tresor-web` (`attachTresor`: the extension verified and loaded, the login handed over).
- **The application's own login** (specs/043): an application that logs its users in - a web page, or any program
  that embeds DuckDB (Python, Go, Rust, Java; .NET with DuckDB.NET on 2.0) - hands tresor its access token for the service, and each renewed one,
  with `tresor_web_token`: no second login, and its refresh token never leaves it. `whoami().login` is `page`;
  another user's token empties the catalog of the previous one's; `attachTresor` takes `token`, `onTokenChange`.
- **Log in from any client** (specs/025): `tresor_login()` answers at once with the link and device code
  (DuckDB UI, notebooks, IDEs) and completes in the background, an ATTACH waiting for it; `tresor_logoff`
  detaches the catalogs on the login (`detach := false` keeps them, taking up the next login); `prompt` to switch
  identity.
- **Pipelines checked live** (specs/027): a managed identity, a managed identity as an app registration's
  federated credential (its v1 token's `aud`, the app id of AzureADTokenExchange, now accepted) and an AKS pod's
  projected token on Azure; a Kubernetes token with Keycloak 26.7+ on kind; the `tresor-live` image.
- **A private CA** (specs/030): DuckDB's `ca_cert_file` is trusted by tresor's built-in client too, beside the
  system's roots - for the ATTACH, a session's calls and renewals, `tresor_login` and `tresor_logoff`.
- **Audit and traces**: every login, lookup, write and grant as a typed event, for DuckDB's log and
  for OpenTelemetry through acl-otel (`tresor_audit_level`, TRSA 1) (specs/011).
- **The protocol `duckdb-secrets/1`** (draft until this release), a reference server in Go and a
  conformance suite (specs/003, 016).
- **Built into another extension** (specs/024): `tresor_sources.cmake` (`TRESOR_EMBEDDED`) and
  `LoadTresorCore`, as hugr-node's `hugr_node` builds tresor in.
- **Platforms**: Linux, macOS and Windows (clang-cl with `/GF-`, specs/022), and wasm (`wasm_eh`, `wasm_mvp`,
  `wasm_threads`): no OpenSSL or sockets of its own, every request through DuckDB's client - the browser's; it loads
  in DuckDB-wasm on DuckDB 2.0, run in CI in a browser in DuckDB-wasm's own shell (specs/042, duckdb-ext-common
  spec 018); `wasm_threads` linked with shared memory, which DuckDB's pipeline leaves out (specs/044).
- **Built for DuckDB 2.0.0** (the `v2.0.0` tag, duckdb-ext-common v0.15.0), together with duckdb-acl and
  acl-otel (specs/014, 019, 021, 023, 028, 031, 034, 038).
- **Docs**, Microsoft Entra ID included: <https://hugr-lab.github.io/tresor/>.
- **Pipelines** in the docs: a job logs in as a service identity, a recipe per executor (Kubernetes,
  GitHub Actions, Azure, a key, a client secret, a token) and dbt-duckdb's profile (specs/026).

[Unreleased]: https://github.com/hugr-lab/tresor/compare/v0.3.3...HEAD
[0.3.3]: https://github.com/hugr-lab/tresor/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/hugr-lab/tresor/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/hugr-lab/tresor/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/hugr-lab/tresor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hugr-lab/tresor/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/hugr-lab/tresor/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/hugr-lab/tresor/releases/tag/v0.1.0
