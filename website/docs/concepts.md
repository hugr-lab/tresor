---
sidebar_position: 3
title: Concepts
---

# Concepts

## The attached catalog is three things

`ATTACH 'tresor:…' AS corp` creates one name with three roles:

1. **A secret storage named `corp`** in DuckDB's secret manager. Its secrets take part in every
   lookup; `CREATE PERSISTENT SECRET … IN corp` stores into the service and `DROP PERSISTENT SECRET …
   FROM corp` deletes there. `SET default_secret_storage = 'corp'` makes the service the default for
   persistent secrets.
2. **A catalog of functions** — `corp.secrets()`, `corp.whoami()`, `corp.grants(…)`,
   `corp.annotate_secret(…)`, `corp.grant_secret(…)`, `corp.revoke_secret(…)` — the view, and the
   management surface for administrators; `corp.variable(…)` and its siblings where the service holds
   variables (optional); and `corp.act_for_sessions(…)` for a duckdb-acl node.
3. **A login.** The identity the attach established is what every call to the service carries.

Several services can be attached at once; each is its own storage and its own catalog.

## Lookup

DuckDB picks a secret by how well its scope matches the path in hand. tresor keeps the list of
secrets your role may use (names, types, scopes — no material) and answers DuckDB's lookup from it;
the **material is fetched only when a secret matches**, and cached until it expires. Secrets the
service marks *dynamic* are generated per request with an expiry — short-lived credentials — and S3
secrets among them are refreshed through httpfs's own `REFRESH auto` when they run out.

What tresor keeps this way is counted in DuckDB's memory: `duckdb_memory()` shows it, with other extensions', under
`EXTENSION`, and it is part of `memory_limit`. It is never written to DuckDB's temporary files.

A secret is served as its extension made it: a type the extension registered with a class of its own
(BigQuery's) reaches it in that class, as one read from a persistent secret file would. Such
extensions usually renew their tokens themselves. For BigQuery, prefer a workload identity
federation config (`external_account_json`): it holds no key, and BigQuery renews its token. An
`access_token` the service mints on every fetch suits a short-lived attach; an authorized user
(`refresh_token`, `client_id`, `client_secret`) works too. Do not serve a service account key
(`service_account_json`): whoever may use the secret gets the long-lived key itself.

## What your role may do

Two kinds of callers, and one rule each:

- **Users use.** You use exactly the secrets an administrator granted to one of your roles or
  groups (`role:…`, `group:…` from your token). You do not create or share secrets in the service:
  keep your own in your DuckDB (`CREATE SECRET`). `corp.secrets()` shows `permissions = [use]`.
- **Administrators manage.** They create, change, annotate and delete secrets, and grant `use` to
  roles and groups. An administrative role does not imply `use`: to use a secret, an administrator
  grants it to one of their own roles, like anyone else. A service may make an administrator one of
  some secret types only (a duckdb-acl node that keeps its users' secrets, of type `acl_user`).
  `corp.whoami()` then shows those types in `can_create`. Such an administrator writes and deletes
  secrets of its types, and grants nothing. A service may also give `use` by rules of its own
  (tresor-server 0.10.0: `use` on a secret type). Such `use` shows in `corp.secrets()`'s `permissions`, never
  in `corp.grants(…)`.

Nobody but an administrator can put a secret where your lookups find it, so nobody can plant one on
your paths.

`corp.whoami()` shows who you are to the service: your `subject` (who you are to it: what you own, what
the audit records), a `name` to read when the service gives one, and your `roles`. An identity provider
may put roles in the token that mean nothing to the service - Keycloak's `default-roles-<realm>`,
`offline_access`, `uma_authorization` - and they show up there too, harmless as long as no grant and no
administrator rule names them. To keep the list to the roles that matter, limit what the token carries
on the clients that log in (DuckDB's, each service account's) - Keycloak: turn off *Full scope allowed*
on the client and add only the service's roles to its scope - or filter them in the service
(tresor-server: the issuer's `ignore_roles`, glob patterns such as `default-roles-*`).

A scheduled job is a caller of its own: it logs in as a service, with a role, never with a person's
login ([Pipelines](./pipelines.md)).

## Acting for users

A server (a DuckDB node behind a gateway, a data platform) runs statements **for** its users. It
holds a role of its own, and an administrator grants that role what the server reads as itself: its
lake, its catalogs, its databases. When a user's session opens, the server obtains a **delegation
grant** for them. Through it:
- **the user gets exactly their own secrets**, as with their own login, for the statements the
  server runs for them (specs/059). Nothing granted to the server passes to its users: what the
  server reads as itself it reads without the grant;
- **an administrator can manage through the server:** only a user who is an administrator, and only
  what the service's policy lets that server pass on.

### A token for the caller

Some secrets are a token rather than a stored credential. Examples are an http API that authorises
per user, or another acl node through quack:

```sql
ATTACH 'tresor:secrets.example' AS corp;
ATTACH 'quack:corp.duck' AS remote (TYPE quack);   -- its secret comes from corp, with your own token
```

An administrator stores such a secret with a parameter the service generates on every read, a
token for the downstream audience (the reference server and tresor-server write it
`mint+exchange://<audience>`, [generated parameters](./reference-server.md#generated-parameters)).
You then get a fresh token of **your own** for it, minted by the identity provider. Through a duckdb-acl
node acting for your session, you get a token of your own in a call acl runs in your context
(`acl_user_call`, a reader granted `AS USER`). Everywhere else the node reads with its own secrets, and
the token is the node's (specs/056). tresor caches it until shortly before it expires.

### On a duckdb-acl node

A node running [duckdb-acl](https://github.com/hugr-lab/duckdb-acl) attaches the service **as
itself** and acts for the users whose sessions it serves:

```sql
CREATE SECRET node (TYPE tresor, FLOW client_credentials, ISSUER 'https://idp.example/realms/corp',
                    CLIENT_ID 'acl-node', CLIENT_SECRET '…');
ATTACH 'tresor:secrets.example' AS corp (SECRET node, ACT_FOR_SESSIONS true);
```

Load duckdb-acl before this ATTACH: `ACT_FOR_SESSIONS` is refused where nothing publishes acl sessions.

A node that installs duckdb-acl from a repository whose secret the service holds attaches tresor
first, and turns acting on once acl is loaded, with no re-attach:

```sql
ATTACH 'tresor:secrets.example' AS corp (SECRET node);   -- the repository's secret is in the lookup now
INSTALL acl FROM '…'; LOAD acl;
CALL corp.act_for_sessions();   -- the options below, in lowercase: exchange := 'on_behalf_of', …
```

- `act_for_sessions()` makes the same checks as `ACT_FOR_SESSIONS`, at the call.
- It is one way: DETACH ends it.
- It is idempotent: the same options again change nothing (`changed = false`), and other options are
  refused.
- It is refused under an acl session.
- A session opened before it gets no grant: it ends, and the next one does.

When a user's acl session opens (a person's, or a service's such as an ETL job), tresor:
1. exchanges the session's token at the identity provider for one meant for the service (not with `EXCHANGE 'none'`);
2. trades that token for a delegation grant;
3. uses the grant for what the session's statements do in the user's name:
   - `corp.secrets()`;
   - `corp.whoami()`, which answers the user, with `actor` = the node;
   - an administrator's management;
   - and the lookups of a **call in the user's context**: an `acl_user_call` an administrator wrote into a virtual
     object, or a reader granted `AS USER` (duckdb-acl spec 207). There the user's own secrets are served, as
     with their own login, never the node's (specs/059), and what the service makes for its caller is made for
     the user.
4. makes a new grant when the session's client comes with a newer token (duckdb-acl spec 229: a Flight client sends its
   renewed token), and revokes the old one. A statement running meanwhile goes on with the new grant;
5. revokes the grant when the session ends.

`corp.secrets()` therefore lists the user's own secrets in every statement of a session, while a lookup outside the
user's context reads the node's. Every other lookup of a session's statement is the node's, as for any client
(specs/056). That includes a door's
connection, DuckLake's data files, attached sources, a reader granted the ordinary way, and anything in a catalog
that does not act for sessions. A user is granted once, in acl. Users of another identity provider, and acl's native
users, have no grant, yet read what acl lets them read.

What goes through the grant never runs with the node's bare identity: it goes through the grant or not at all. If
the grant is still pending, it waits up to `SESSION_GRANT_WAIT` seconds (10 by default). If the exchange or the
grant failed, lookups in the user's context find nothing and explicit calls fail with the reason.

A grant ends with the token it was made with. If no newer token came by then, or the service revoked the grant, every
lookup in the user's context fails with "connect again", also for a path no secret covers. A client that renews its
token gets its secrets back in the same session; one that cannot (the quack protocol has no such message) connects
again.

| Option | Default | |
| --- | --- | --- |
| `ACT_FOR_SESSIONS` | `false` | act for duckdb-acl's sessions |
| `EXCHANGE` | `'token_exchange'` | `'token_exchange'` (RFC 8693: Keycloak, Okta, …), `'on_behalf_of'` (Entra) or `'none'` (the session's own token, below) |
| `EXCHANGE_SCOPE` | — | the scope asked for; required for `on_behalf_of` (`api://…/.default`) |
| `EXCHANGE_AUDIENCE` | the discovery's | the audience users' tokens are exchanged for; without it, the discovery's is accepted only if the node's own token carries it. With `'none'`: the audience a session's token must name to be sent; required |
| `SESSION_GRANT_WAIT` | `10` | seconds a call through a session's grant waits for it |

**`EXCHANGE 'none'`** sends the session's own token to the service, with no exchange at the identity provider:

```sql
ATTACH 'tresor:secrets.example' AS corp (SECRET node, ACT_FOR_SESSIONS true,
    EXCHANGE 'none', EXCHANGE_AUDIENCE '<the nodes audience>');
```

- The service must be configured to take tokens for the nodes' audience; otherwise it answers 401 and the session
  gets no grant.
- The node needs no client at the identity provider, so a `managed_identity` login can act too.
- That token opens the nodes as the user until it expires, so use it only with a service you trust as you trust the
  nodes. It goes to the API address the service's discovery names. It is sent only when the operator writes `'none'`, and only if it is a JWT that names `EXCHANGE_AUDIENCE`
  and comes from the issuer the node logs in with.

With the other two, the identity provider must allow the node's client to exchange tokens. In Keycloak (standard token
exchange):
- set `standard.token.exchange.enabled` on the node's client;
- give the users' client an audience mapper that names the node's client;
- give the node's client an audience mapper that names the service's client.

The test realm in `server/testdata/keycloak` has all three. For Entra, see
[Microsoft Entra ID](./entra.md#a-node-acting-for-its-users-duckdb-acl). With Entra, the token's `iss` must equal
the issuer the node logs in with: v1 tokens (`https://sts.windows.net/<tenant>/`) against a v2
issuer are refused as "from another issuer".

### A service's pool acting for its users

A service connected to the node - an MCP server, a GraphQL interface - may keep a pool of connections and run its
users' statements over them, each call carrying the user's token (duckdb-acl spec 223). For each user the pool acts
for, acl keeps a record: a session of the user's with no connection of its own, whose principal names the pool as
its **actor**. acl opens it with the user's token and ends it when that token expires; the user's next call opens a
new one. tresor acts for such a session as for a user's own (specs/061): it exchanges the token at the open, uses
the grant in the user's context and for the user's management, and revokes it at the end. So there is an exchange
and a grant per user per token lifetime, made at the user's first call in it. Three things differ:

- **Nothing is served across statements.** What tresor fetches for the session serves only the statement that asked:
  the list, a secret's material, a variable, a computed value the service lets be reused. A statement is acl's: one
  id on every connection its work runs on (a call's bind and execution, a scalar call per chunk, a call script),
  and within it a secret is fetched once. The next statement lists and fetches again, and drops what the earlier
  ones fetched; the session's end drops the last statement's. A grant revoked at the
  service therefore refuses the next statement, not one minutes later. The session's end, a refused grant and a
  logoff stop the serving at once, within a running statement too.
- **It fails closed.** In the user's context, a lookup tresor cannot answer is an error, never "no match", which
  would let DuckDB take another storage's secret (the node's own). That covers a service it cannot reach, a grant
  that failed or was refused, and a session that ended. `duckdb_secrets()` then lists nothing of the service's.
- **Its events name the pool**: `actor` and `actor_session` ([the audit](./reference.md#the-audit)).

The cost: a statement of such a session pays a list and a material fetch for each secret it uses, and a mint for
each computed value - once per statement, not per chunk or per file.

## What tresor did: audit and traces

tresor records what it did as events: logins and logouts, secret lookups and refreshes, writes, drops,
annotations, grants and revocations, and on a duckdb-acl node each session's delegation grant
(obtained, renewed, failed, revoked, rejected, expired). An event names:
- the service and the caller (on a session a service's pool acts in, the pool too);
- the secret (never its material);
- the outcome, and for a refusal a bounded reason code;
- the time the service took.

It never carries a token, a session handle, a grant id or a statement's text. The events go to two
places, each off unless you ask for it:

- **DuckDB's log.** `tresor_audit_level` is `off` (the default), `denied` (refusals and failures) or
  `all`. DuckDB keeps a row only while its own logging is on for the `tresor` type:

  ```sql
  SET tresor_audit_level = 'all';
  CALL enable_logging('tresor');
  SELECT kind, outcome, secret, reason_code, duration_us FROM duckdb_logs_parsed('tresor');
  ```

  A row written for a statement names its connection and query, like any DuckDB log row. A lookup
  served from tresor's memory is not logged: a scan asks for its secret once per file.
- **The `tresor_audit` contract** (duckdb-ext-common), for an exporter loaded beside tresor. On a
  duckdb-acl node, [acl-otel](https://github.com/hugr-lab/acl-otel) turns the events into
  OpenTelemetry logs, spans and metrics. With no exporter loaded, no event is even composed.

**Traces.** On a duckdb-acl node, tresor's calls to the service for a statement go in its trace:
the `traceparent` and correlation id duckdb-acl publishes for a session's statement, and for the
node's own work for a statement acl decided (writing a user's secret for a `CREATE USER`, say).
When the caller sent no trace, acl makes one, not sampled, so every hop's audit still shares its
trace id. The events of those calls carry it, and an exporter places tresor's work in the trace of
the statement that caused it; the events of a login, a logout and acting for sessions carry none.
tresor also sends the `traceparent` to the service ([protocol, Tracing](./protocol.md#tracing)), so
a service that traces continues the same trace, and the correlation id as `X-Correlation-Id` when it
is 1 to 128 characters of letters, digits, `.`, `_`, `:` and `-`. An id of another shape (a space, a
`/`, base64's `+` and `=`) stays on tresor's and acl's events and does not reach the service.

