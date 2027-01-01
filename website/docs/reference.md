---
sidebar_position: 3.9
title: SQL reference
---

# SQL reference

Everything tresor adds to DuckDB, in one place. `corp` stands for the name of an attached service.

## ATTACH

```sql
ATTACH 'tresor:<host>[:port][/base]' AS corp [(option value, …)];
```

The path has no scheme: https is implied. With `https://` DuckDB would require httpfs and attach read-only
before tresor sees the path.

| Option | Value | Default | Meaning |
| --- | --- | --- | --- |
| `LOGIN` | `'auto'`, `'browser'`, `'device'` | `'auto'` | A person's login. `auto` opens a browser where one can open, else the device flow ([Getting started](./getting-started.md)). Naming it means a person logs in: no `tresor` secret is looked up. |
| `ISSUER` | the issuer URL | — | Which identity provider, when the service's discovery lists several. Required then. |
| `SECRET` | a `tresor` secret's name | the one whose `SCOPE` covers the path | A service's login (below). Not with `LOGIN`. |
| `INSECURE_HTTP` | boolean | `false` | Plain http, for a service on this machine only (`127.0.0.1`, `::1`, `localhost`). |
| `LOGIN_TIMEOUT` | seconds | `300` | How long a person's login waits. |
| `REMEMBER` | boolean | `true` | Keep a person's login in the credential store (`tresor_keychain`). `REMEMBER true` is refused for a service's login. |
| `ACT_FOR_SESSIONS` | boolean | `false` | On a duckdb-acl node: act for each session's user, in its management and in the calls acl marks the user's context ([Concepts](./concepts.md#on-a-duckdb-acl-node)); every other lookup is the node's. Needs a service login of flow `client_credentials` or `federated` (or `managed_identity`, with `EXCHANGE 'none'`). |
| `EXCHANGE` | `'token_exchange'`, `'on_behalf_of'`, `'none'` | `'token_exchange'` | With `ACT_FOR_SESSIONS`: RFC 8693, Entra's On-Behalf-Of, or the session's own token sent as it is ([Concepts](./concepts.md#on-a-duckdb-acl-node)). |
| `EXCHANGE_SCOPE` | text | — | With `ACT_FOR_SESSIONS`: the scope asked for. Required with `on_behalf_of` (`api://…/.default`), refused with `none`. |
| `EXCHANGE_AUDIENCE` | text | the discovery's `audience`, when the node's own token is issued for it | With `ACT_FOR_SESSIONS`: the audience users' tokens are exchanged for. Required when the discovery sets `audience_parameter`; ignored with `on_behalf_of` (its scope decides). Required with `none`: the audience a session's token must name to be sent. |
| `SESSION_GRANT_WAIT` | seconds, 0 to 600 | `10` | With `ACT_FOR_SESSIONS`: how long a call through a session's delegation grant waits for it, from the session's open or its token's renewal. |

## The `tresor` secret: a service's login

```sql
CREATE SECRET <name> (TYPE tresor, SCOPE 'tresor:<host>', FLOW '<flow>', …);
```

An `ATTACH` with no `LOGIN` takes the `tresor` secret whose `SCOPE` covers its path, or the one `SECRET`
names. Only `FLOW` and the options of that flow are accepted:

| `FLOW` | Required | One of | Optional |
| --- | --- | --- | --- |
| `client_credentials` | `CLIENT_ID`, `ISSUER` | `CLIENT_SECRET`, `PRIVATE_KEY_FILE` | `OAUTH_SCOPE`, `KEY_ID`, `CERTIFICATE_FILE` (both with `PRIVATE_KEY_FILE`) |
| `federated` | `CLIENT_ID`, `ISSUER` | `ASSERTION_FILE`, `ASSERTION_SOURCE` (`'github_actions'` with `ASSERTION_AUDIENCE`, `'azure_managed_identity'`, or both for `'spiffe'`: `ASSERTION_FILE` the JWT-SVID, with `SPIFFE_ID`, the `sub` it must be) | `OAUTH_SCOPE`, `ASSERTION_AUDIENCE` (with `ASSERTION_SOURCE`; for `spiffe` the SVID's `aud`, default the issuer), `IDENTITY_CLIENT_ID` (with `azure_managed_identity`), `ASSERTION_TYPE` (`'jwt-bearer'`, or `'jwt-spiffe'` with `spiffe`, its default) |
| `managed_identity` | `ISSUER`, `AUDIENCE` | — | `CLIENT_ID` (a user-assigned identity) |
| `token` | — | `TOKEN`, `TOKEN_FILE` (read at the login, before it expires and after a 401) | `SPIFFE_ID` (with `TOKEN_FILE`: the file holds a JWT-SVID, the `sub` it must be) |

`CLIENT_SECRET` and `TOKEN` are redacted. A file option names a path that is read at each login, never
stored. Recipes for each platform: [Pipelines](./pipelines.md).

The `tresor` provider of the `s3`, `r2`, `gcs` and `aws` types (`TRESOR_SERVICE`, `TRESOR_SECRET`) is how
httpfs's `REFRESH auto` renews a dynamic secret from the service. httpfs calls it; you do not.

## Settings

| Setting | Values | Default | Meaning |
| --- | --- | --- | --- |
| `tresor_keychain` | `auto`, `off`, `memory` | `auto` (from `TRESOR_KEYCHAIN` when set; `memory` in wasm) | Where a person's login is remembered: the OS credential store, nowhere, or this instance's memory. |
| `tresor_http_client` | `builtin`, `duckdb` | `builtin` (from `TRESOR_HTTP_CLIENT` when set; `duckdb` in wasm) | tresor's HTTP client: its own, or DuckDB's (httpfs natively, the browser's in wasm). An ATTACH keeps the one it started with. |
| `tresor_audit_level` | `off`, `denied`, `all` | `off` | What tresor writes to DuckDB's log, type `tresor` (below). |

DuckDB's own `ca_cert_file` is trusted by tresor too, and `enable_external_access = false` stops tresor's
requests unless `allowed_directories` / `allowed_paths` name their URL ([Security model](./security.md)).

## Functions

### Of the extension

| Function | Returns | |
| --- | --- | --- |
| `tresor_version()` | `VARCHAR` | tresor's version (`v0.3.3`). |
| `tresor_login(service [, login := …, issuer := …, insecure_http := …, remember := …, prompt := …])` | `service`, `issuer`, `client_id`, `flow`, `status`, `url`, `user_code`, `expires_at` | A person's login, answered at once and completed in the background ([From DuckDB UI, Python and IDEs](./clients.md)). `prompt` is `login`, `select_account`, `consent` or `none`. |
| `tresor_logoff([catalog] [, service := …, issuer := …, client_id := …, detach := …])` | `service`, `issuer`, `client_id`, `removed`, `revoked`, `detached` | Forget a login: every login attached here, the one of a catalog, or one named by service, issuer and client id (all three). Also forgets an application's tokens (`tresor_web_token`). `detach := false` keeps the catalogs, waiting for the next login. |
| `tresor_web_login(service, refresh_token [, issuer := …, insecure_http := …])` | `service`, `issuer`, `client_id` | A login made elsewhere (a web page), handed over by its refresh token, in memory only ([In a web application](./web.md)). |
| `tresor_web_token(service, access_token [, issuer := …, insecure_http := …])` | `service`, `issuer`, `expires_at` | The application's own access token for the service, and each renewed one ([In your application](./embedding.md)). |
| `tresor_secret_param(secret, key)` | `VARCHAR` | One parameter of a secret as DuckDB holds it, with its type (`INTEGER 1433`). A key the service lists in `redact_keys` shows `<TYPE> <redacted>`. Needs `allow_unredacted_secrets`. A diagnostic. |

`service` is `'tresor:<host>'`, as in `ATTACH`. Pass tokens as prepared-statement parameters, never in the
statement's text.

### Of an attached service

| Function | Returns | |
| --- | --- | --- |
| `corp.whoami()` | `service`, `issuer`, `subject`, `roles`, `actor`, `expires_at`, `can_create`, `login`, `name` | Who is logged in. `can_create` is the secret types the caller may create: `[*]` any, `[]` none, or a scoped administrator's types. `login` is `browser`, `device`, `remembered`, `page`, `client_credentials`, `private_key_jwt`, `federated`, `managed_identity` or `token`. |
| `corp.secrets()` | `name`, `type`, `provider`, `scope`, `comment`, `owner`, `permissions`, `dynamic`, `updated_at`, `version` | The secrets the caller may see, never their material. |
| `corp.grants(secret)` | `id`, `principal`, `verbs` | A secret's grants (administrators). |
| `corp.grant_secret(secret, principal, ['use'])` | `id`, `principal`, `verbs` | Give `use` to a `role:` or `group:` principal. |
| `corp.revoke_secret(secret, principal)` | `id`, `principal`, `verbs` | Take it away. |
| `corp.annotate_secret(secret, comment)` | `name`, `comment`, `version` | Set the comment. |
| `corp.variable(name [, fallback])` | `VARCHAR` | A variable's value (scalar). With a fallback, a missing one is the fallback; one you see without `use` stays an error. |
| `corp.variables()` | `name`, `comment`, `sensitive`, `version`, `permissions` | The variables the caller may see. |
| `corp.set_variable(name, value [, comment := …, if_not_exists := …])` | `name`, `version` | Create or replace a variable (administrators). |
| `corp.drop_variable(name [, if_exists := …])` | `name`, `dropped` | Delete it. |
| `corp.variable_grants(name)`, `corp.grant_variable(name, principal, ['use'])`, `corp.revoke_variable(name, principal)`, `corp.annotate_variable(name, comment)` | as for secrets | The same for variables. |
| `corp.mint(secret, param, input BLOB [, context MAP(VARCHAR, VARCHAR)])` | `BLOB` | A [computed parameter](#computed-parameters) for the caller (`corp.mint('backups', 'private_key', blob)`): the service computes it from the input. Needs `use` on the secret and `allow_unredacted_secrets`, as any view of material. A diagnostic; an extension reaches it through the secret manager. |
| `corp.act_for_sessions([exchange := …, exchange_scope := …, exchange_audience := …, session_grant_wait := …])` | `service`, `exchange`, `audience`, `scope`, `changed` | Start acting for duckdb-acl's sessions later than ATTACH, with the same checks. |

The variable functions are refused for a service that does not advertise variables (`capabilities.variables`). Secrets are written with
DuckDB's own statements: `CREATE [OR REPLACE] PERSISTENT SECRET … IN corp`, `DROP PERSISTENT SECRET … FROM
corp`. Any DuckDB function that reads secrets (`duckdb_secrets()`, `which_secret(path, type)`) sees the
service's, with `storage = 'corp'`.

### Computed parameters

Some values a secret stands for are never handed out: SQL Server's backup key is an RSA private key that stays in
the service, and a reader needs only the unwrap of the content key a backup carries. Such a parameter holds, instead
of its value, the service's reference to the operation that computes it: `private_key = 'mint+unwrap://…'`
([the protocol](./protocol.md#computed-parameters)). tresor keeps it as the value, so a secret read back and written
again keeps it. A consumer chooses among secrets by scope, then checks the certificates of each one it fetches.

An extension asks for the value through duckdb-ext-common's `secret_compute` contract, by the storage the secret came
from - it works with DuckDB's secret manager and never names tresor. tresor computes it for the statement's caller
(the node, or a duckdb-acl session's user) with a request to the service each time, unless the service lets it reuse
a value (`cache_ttl`): then for that caller only, in memory. Several attached services each compute their own
secrets'. In SQL, `corp.mint` makes the same call.

**Who may.** Only an administrator writes a secret with a reference, and writing one that points at a key secret
needs `update` on it. Computing needs `use` on the secret that holds the reference. The key itself is never served.
Whoever holds `use` can unwrap any blob that certificate wraps, so one certificate serves one audience.

**The keys** are a secret of the service's own type, which it never lists, never serves and refuses grants on:

```sql
CREATE PERSISTENT SECRET backup_keys IN corp (TYPE tresor_unwrap_key, KEYS '-----BEGIN PRIVATE KEY-----…');
CREATE PERSISTENT SECRET sales_backups IN corp (TYPE mssql_backup_key, CERTIFICATES ['<base64 DER>'],
    PRIVATE_KEY 'mint+unwrap://key/backup_keys', SCOPE 'az://backups/sales/');
FROM corp.grant_secret('sales_backups', 'role:sales-restore', ['use']);
```

`KEYS` is the keys' text: one PEM, or several one after another. A `tresor_unwrap_key` is created only `IN` an
attached service, never in DuckDB's memory or local file. The PEM passes through the administrator's DuckDB once; to
avoid that, write the key in the service's console. The consumer's own type decides how it names its params:
mssql's `mssql_backup_key` (an EKM key's has `THUMBPRINTS` instead of certificates) is in
[its documentation](https://github.com/hugr-lab/mssql-extension/blob/main/website/docs/reading/backups.md#keys-kept-in-a-secrets-service).
Its `SCOPE` is a prefix of the backups' paths, ending in `/`.

**The reader** holds the role, not the key. mssql chooses the secret by the backup's path and certificate, and asks
tresor for that backup's key; the storage's own secret (`az://…`) may come from the service too:

```sql
ATTACH 'tresor:secrets.corp.example' AS corp;
FROM mssql_backup_scan('az://backups/sales/sales_full.bak', 'dbo', 'orders');
```

tresor-server serves computed parameters from version 0.9.0, with the keys also behind a vault reference or in a KMS
(EKM in Azure Key Vault): [backup keys](https://hugr-lab.com/docs/tresor-server/backup-keys/). It says which
paddings each key's source serves, and so which SQL Server versions' backups.

#### For an extension

What a consumer of `secret_compute` can count on (duckdb-ext-common v0.17.0 and later; tresor pins v0.19.0: the
contract `SCMP`, version 1):

- **Finding the secret.** `GetSecretByName(name, 'corp')`, or a lookup by path, finds nothing - no error - for a
  secret that is not there or that the caller may see but not use, and in a service that is detached or logged off.
  The list does not fail: when the service cannot be reached, the last one is used (none, for a caller never listed).
  Errors come when a secret's material is fetched (and kept a while once read). An unreachable service, an answer other
  than `403` or `404`, or a renewal of the login that fails for now throws `IOException`. A login that is over (the
  identity provider refuses the refresh, or the service the renewed login) throws `InvalidInputException`. Asked with
  no storage, DuckDB tries each in turn, so such an error also stops a lookup a local secret of that name would answer.
- **Computing.** `Compute` never throws. It fails with a kind:

  | Kind | When |
  | --- | --- |
  | `DENIED` | the caller may not use the secret: no `use`, the secret revoked or deleted since the list, a duckdb-acl session's grant refused, a login that is over; or no statement is running |
  | `NOT_COMPUTED` | nothing here computes it: no such secret for this caller (as in a logged-off service, or one unreachable since before the secret was listed), no computed param of that name, a reference to another operation than the one asked, a service without `capabilities.mint`, a detached one |
  | `INVALID_INPUT` | over 64 KiB, or the service's `422`: for `unwrap`, one answer for every input or context it cannot unwrap |
  | `UNAVAILABLE` | the service cannot be reached or answers `429`, `502`, `503`, `504`, the login cannot be renewed for now, or the statement's interrupt ended a wait for a login or a grant: may work later |
  | `FAILED` | anything else: `403 mint_refused`, a `500`, an answer without a value |

- **How long.** A request to the service has a 30-second timeout to connect and another for each read, which is not a
  bound on the whole exchange. A renewal of the login before it (a minute before the token expires) and one retry after
  a `401` add their own. A value not cached usually takes three requests: the list, the material (for the param's
  reference), the mint. A query's interrupt is not seen during a request: tresor checks it only while it waits for a
  login `tresor_login` started, or for a duckdb-acl session's delegation grant.
- **For whom.** The statement's caller, as for a lookup. The call needs no `allow_unredacted_secrets`; `corp.mint`,
  which shows the value in SQL, does.
- **One contract.** The header is compiled into both extensions: build against the release tresor pins. The registry
  they meet in is stamped, and on another version whichever side comes second gets nothing from it - the consumer no
  registry, or its call `NOT_COMPUTED` - never a misread.

## The audit

With `tresor_audit_level` other than `off` and DuckDB's logging on for the `tresor` type
([Concepts](./concepts.md#what-tresor-did-audit-and-traces)), each event is a row of
`duckdb_logs_parsed('tresor')` with these columns:

| Column | |
| --- | --- |
| `kind` | `login`, `logout`, `lookup`, `refresh`, `write`, `drop`, `annotate`, `grant`, `revoke`, `session_grant`, `mint` |
| `outcome` | `ok`, `none` (an `IF [NOT] EXISTS` that changed nothing), `denied`, `error` |
| `reason_code` | on `denied` / `error`: `no_verb`, `not_found`, `actor_not_allowed`, `mint_refused`, `invalid_input`, `rate_limited`, `unauthenticated`, `service_unavailable`, `transport`, `invalid`, `no_grant`, `other` |
| `reason` | tresor's own words, bounded: never an exception's or the service's text |
| `service`, `host` | the catalog (`corp`) and the service it names |
| `login` | the login's flow |
| `principal`, `user` | who the call was for: the login's subject, and on a duckdb-acl node the session's user |
| `acl_session`, `correlation_id`, `traceparent` | on a duckdb-acl node: the session, and the statement's correlation id and trace context |
| `actor`, `actor_session` | on a session a service's pool acts in ([Concepts](./concepts.md#a-services-pool-acting-for-its-users)): the pool's principal (`subject:<issuer>\|<sub>`) and the pool session's id; NULL otherwise |
| `secret`, `secret_type` | the secret's name and type, never its material |
| `cached` | always false in a row: a lookup served from tresor's memory is counted, not logged |
| `dynamic` | the secret is generated per caller |
| `target` | `grant` / `revoke`: the `role:` or `group:` principal |
| `duration_us` | the service calls' time; NULL when none was made |
| `detail` | what kind of event within its `kind`: for `login` e.g. `remembered`, `web_login`, `web_token`, `act_for_sessions`, `resumed`, `resumed_other`; for `logout` `logoff` or `logoff_revoked` (none at DETACH); for `session_grant` `obtained`, `renewed` (made with the session's newer token), `failed`, `revoked`, `rejected`, `expired` |
| `seq` | per instance, increasing, in delivery order |

The same events reach an exporter through the `tresor_audit` contract (acl-otel), with the same fields.
