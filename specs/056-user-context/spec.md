# Spec 056: delegation only in the user's context - the node's secrets on every other connection (acl spec 207, ACLC 4)

- **Status**: implemented - duckdb-ext-common v0.19.0 (ACLC 4); merges with duckdb-acl #374 the same day. Amended by
  059: through the grant the service applies the user's own `use`, no longer the node's
- **Date**: 2026-12-10
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 207 (calls in the user's context). The owner, here, 2026-12-10: the user's secrets
  only when both hold - the catalog acts for sessions (`ACT_FOR_SESSIONS`) and acl marks the connection the user's
  context - "а не как сейчас безусловно" ("not unconditionally, as now"). It replaces this spec's first draft of
  2026-12-09 ("option 2": static material as the node under every session, dynamic through delegation), which is not
  to be built. It narrows specs/008 and 015 ("a statement under a session never runs with the node's bare identity")
  to the connection acl marks the user's context, in a catalog that acts for sessions.

## Summary

Today tresor delegates every secret lookup under an acl session. A DuckLake table read by a session then looks its
data-file secret up as the user, so the user needs a grant of the node's secret in the secrets service besides the
grant in acl, and the read fails without it. Native users and users of another issuer have no grant at all. The owner:
"два раза выдавать доступ в tresor и в acl нельзя" ("granting access twice, in tresor and in acl, is not allowed").

acl spec 207 makes the place where a session's reads are the user's explicit. A **call in the user's context**
(`acl_user_call` in an administrator's definition, or a grant `AS USER` on a reader or `COPY`) runs on a connection of
its own. acl marks that connection, and only it, with `AclSessionView::user_context = true` (ACLC 4). A lookup gets
the user's secrets only when both hold: the catalog acts for sessions (`ACT_FOR_SESSIONS`) and the connection is the
user's context. Everywhere else - a session's door connection, or any connection of a catalog that does not act for
sessions - a lookup gets the node's secrets, as without a session.

## Problem

- A view whose body reads `s3://…`, and a DuckLake attached by the node, look their storage secret up on every file
  open, in the reader's statement. httpfs's `KeyValueSecretReader` takes the opener's `ClientContext`; DuckLake reads
  only its own `ducklake` secret at ATTACH, and its data files go through DuckDB's file system.
- Under a session, `CallerFor` gives every such lookup the session's grant, or a refusal. An IdP user of the issuer
  tresor exchanges at needs nothing in tresor (under a grant `use` is the node's own), but the read is refused to:
  - a native user (acl spec 192), whose session carries acl's ticket and no IdP token;
  - a user of another issuer, since tresor exchanges only at the IdP that issued the token.
- A read that must be the user's (a file only the user may read, a service that must see who asked) and a read that
  must be the node's (the lake) can sit in one statement. A per-session or per-statement rule cannot serve both; acl's
  per-call connection can.

## Design

**Who a call goes as**, by what acl publishes on the connection (`CallerFor`, `src/tresor_storage.cpp`):

| Connection | Lookups, `GetSecretByName`, `duckdb_secrets()`, `corp.variable()`, computed parameters | Writes, drops, grants, annotations, `corp.whoami()`, `corp.secrets()`, variable management |
| --- | --- | --- |
| no session published (the node's own work, outside an acl node) | the node | the node |
| a session, `user_context = false` (a door's connection, a call's reading connection) | **the node**, as without a session | the session's grant; refused without one (as today) |
| a session, `user_context = true`, the catalog acts for sessions | the session's grant; refused without one, never the node | the session's grant; refused without one (as today) |
| a session, `user_context = true`, the catalog does not act for sessions | **the node**, as without a session | refused: "does not act for duckdb-acl sessions" (as today) |
| `AclConnection::Reach` refuses (another contract) | refused | refused |

- **The node, under a session**, keeps the session on the caller: `user`, `acl_session`, the `traceparent` and the
  correlation id (specs/054, 055) go on tresor's events and on the wire. The service's log names the node; the trace
  joins it to acl's audit, which names the user. It shares the node's view (one listing and material cache for every
  session). It never waits for a grant: `SESSION_GRANT_WAIT` applies only where a grant is used.
- **Dynamic secrets outside the user's context** are made for the node, as without a session. This is what a
  federated `hugr` secret (hugr-platform spec 014) means: its `mint+exchange://` token is the node's workload identity,
  and a reconnect in a user's statement refreshes it. A secret meant only for people is granted only to people
  (`hugr_door`: "never the nodes' identities"), so the node never holds `use` of it.
- **The user's secrets need both conditions.** `ACT_FOR_SESSIONS` is the catalog's opt-in to the user's secrets at
  all, and `user_context` says where in a session they are meant. A catalog that does not act for sessions serves
  every lookup the node's secrets, in a call's connection too, as for any client. An `acl_user_call` on such a node
  reads with the node's secrets. Its management under a session is refused, as today.
- **Management under a session stays delegated, on any connection** (acl's proposal):
  - a secret a principal creates has the user as its writer;
  - an administrator manages through the node only as an administrator (spec 009);
  - `whoami()` answers the user.
- **The contract** (duckdb-ext-common v0.19.0, ACLC 4): `AclSessionView` gains `bool user_context = false`.
  tresor re-pins duckdb-ext-common to the tag the same day as acl and acl-otel; `scripts/ci/acl_checkout.sh` moves
  to duckdb-acl #374's squash commit. ACLC 3 and 4 refuse each other: across them `Reach` refuses, and tresor
  refuses everything, as today.
- **Code:** `CallerFor(context, CallerPurpose)`. `USE` covers lookups, `GetSecretByName`, `duckdb_secrets()`,
  httpfs's refresh, `corp.variable()` and `/mint`. `MANAGE` covers writes, drops, the grant functions, `whoami()`,
  `secrets()`, `variables()` and variable writes. A USE outside the rule gets `Caller::as_node`: it goes as the
  node, through the node's view, and keeps `acl_session`, `user` and the trace.
- **acl_stub** (`test/extension/acl_stub`): a BOOLEAN setting `acl_stub_user_context` (default false), published
  with the session view.
- **Protocol:** no normative change (under a grant `use` is the server's own already). A non-normative sentence in
  Delegation: a server may serve a user's statement with its own identity where its own policy is the gate, and
  delegates where the user's own secrets are meant.
- **Audit:** no layout change. `principal` is the node's login and `user` the session's user, in both cases. acl's
  own events mark a call (`detail = user_call`) and share the trace.

## Enforcement & security

- **acl's gate is the only gate for the node's secrets** on a session's door connection, as it was for IdP users
  under a grant (security.md: "The node's secrets are kept from users by acl's function gate, not by the
  credentials"). This now covers native and foreign-issuer users too. Every secret the node holds `use` of is reachable
  from a session's statement through a function acl lets that user call: readers, scanners, ATTACH, a URL fetcher. That
  includes the policy catalog's login. acl's categories keep such functions from those who must not have them.
- **In a catalog that acts for sessions, the user's context never falls back to the node**: a grant, or a refusal
  (a native user's session, an exchange that failed). acl alone sets `user_context` (`AclBinding`, set by acl's code
  only), and only for a call's connection.
- **Behaviour change without an opt-in.** A node whose tresor catalog did not act for sessions refused every lookup
  in a session's statement. After this change it serves the node's secrets there, as for any client. CHANGELOG, under
  Changed, says so.
- **Version mismatch:** an acl of another contract version gets nothing from tresor (`Reach` refuses), as today.

## Testing

- The fake service's `traced` secret (dynamic, never cached) reports `as_seen`, the subject the read went as: the
  grant's user, or the node.
- `test/sql/attach/actor.test` (acl_stub):
  - under a session outside the user's context, `as_seen` is the node;
  - with `acl_stub_user_context = true` it is alice, and the existing assertions of the delegated path run there;
  - a user of another issuer, whose session has no grant, reads the node's secret outside the user's context and
    nothing inside it;
  - a catalog that does not act for sessions serves the node's descriptors even in the user's context, and refuses
    `whoami()` and `secrets()`;
  - `acl_stub_stamp` answers 4 (ACLC 4).
- `variables.test`:
  - `whoami_var` is `for:client:etl` outside the user's context and `for:alice` inside it;
  - a session with no grant is refused inside it.
- `mint_sessions.test`: the node computes outside the user's context, and the session's user inside it. The later
  assertions, including the interrupted wait, run in the user's context.
- `audit.test` passes unchanged: events under a session keep `acl_session` and `user` on the node's path too.
- `test/sql/reference_server/actor.test` (Keycloak): the session's lookups run in the user's context, so the real
  exchange and grant still serve them.
- `test/acl/actor.sql` (real acl at #374):
  - the session's door statements read as the node and still find `acl_lake`;
  - the audit visibility check counts the session's logged events (`tresor_audit_level = 'all'`), since its lookups
    in a catalog that does not act are no longer refusals;
  - the user-context wiring with real acl is duckdb-acl spec 207's own test (a fake service reading the contract).

## Docs

- `security.md` and `concepts.md` (acting for sessions): the table above replaces "never falls back to the node's
  bare identity".
- `reference.md`: `ACT_FOR_SESSIONS`, `SESSION_GRANT_WAIT`.
- `protocol.md`: the sentence in Delegation.
- `CLAUDE.md`'s key rule: delegation in the user's context and for management; the node's secrets elsewhere, gated by
  acl.
- The pin table: duckdb-ext-common's new tag, ACLC 4.

## Alternatives considered

- **Option 2 (this spec's first draft):** static material as the node under every session, dynamic through
  delegation. It could not give a user their own secret for one read and the node's for another in the same
  statement. It would also have made a federated `hugr` token the user's on a reconnect in a user's statement.
- **Delegation for a native subject on the node's word** (a protocol change): the service would name a user whose
  only proof is the node's word, which the trace join already gives.
- **Binding the storage secret at ATTACH, or a mark per attachment:** a lookup carries only (path, type,
  transaction), never the attachment or the view it serves. httpfs and DuckLake resolve on every open.

## Follow-ups

- An event field that says a call was made in the user's context, if acl-otel needs it beyond the trace join.
