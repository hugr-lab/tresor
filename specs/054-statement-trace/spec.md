# Spec 054: the node's own calls in the statement's trace

- **Status**: implemented (duckdb-ext-common v0.18.0, duckdb-acl #368)
- **Date**: 2026-12-09
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 204 (accepted by the owner 2026-12-09), and the owner's go-ahead here (2026-12-09)

## Summary

tresor sends a statement's trace to the service, and carries it on its events, only under a duckdb-acl session.
The node's own calls for a statement acl decided go untraced. The case in point is spec 192's addendum: a `CREATE USER`
makes the node write the native user's secret and grant it as itself. tresor-server's audit then has nothing that
joins it to acl's `admin` event.

duckdb-acl now publishes the statement's trace on its connection apart from any session (`acl_connection` contract 3,
`AclConnection::CurrentTrace`). tresor takes the trace from there for every caller, the node and a session alike.

## Problem

`TresorSecretStorage::CallerFor` read the trace from `AclSessionView`. That view exists only under a session, so a call
outside one ("the node itself") had no `traceparent` header and an event with no trace. Two kinds of acl's work are
affected:

- what acl does for a statement on its internal connection (spec 192's `WriteNativeUser` / `DropNativeUser`);
- the statements of a gateway that names a role or a token rather than a session.

## Design

- In `CallerFor`, once the contract is reached: if `CurrentTrace` gives a trace, its `traceparent`
  (`ValidTraceparent`, so only a well-formed one) and its `correlation_id` go on the caller.
  - Otherwise, under a session, the view's fields go on the caller, as before.
  - Then the session (or none) is resolved as before.
- Every call through `CallerFor` is covered: lookups, material, writes, grants, variables, `secrets()`, `whoami`,
  mint. `Caller::Call` already sends the `traceparent` header for any caller, and `Audited::For` copies both fields
  onto the event.
- One source. acl publishes the same effective value in both places: the trace, and the view's
  `traceparent` / `correlation_id` (a minted one included). The view's fields are only a fallback for a publisher of
  the session alone.
- No `minted` on tresor's event, and no `tresor_audit.hpp` change (agreed with acl, spec 204). Reasons:
  - acl mints with flags `00`, so acl-otel's tresor lane makes no span of one (an unsampled trace is a record only);
  - the log record keeps the trace id, which is the join;
  - acl's own event carries `minted` for the same trace id.
- Left as they were: what does not go through `CallerFor` carries no trace, even inside a traced statement:
  - the ATTACH login and the list it fetches, and the DETACH logout;
  - `act_for_sessions` (its refusal event keeps the correlation id, as before);
  - the actor's grant exchange and its `session_grant` events.
- The protocol is unchanged (`traceparent` on any request). Its Tracing section now says the trace may be of the
  node's own work.

### Pins

duckdb-ext-common moves to tag `v0.18.0` (a64f13c, its spec 021): `acl_connection.hpp` at ACLC 3, a layout change,
and `acl_audit.hpp` at ACLA 4, which tresor does not include. `ACL_COMMIT` moves to duckdb-acl #368, which pins the
same tag. tresor, duckdb-acl and acl-otel re-pin on the same day; hugr-node compares the three headers byte for
byte.

## Enforcement & security

- A trace grants nothing. It is validated again here (`ValidTraceparent`, version `00`, no all-zero id), and a
  malformed one is neither sent nor carried.
- acl withdraws the trace at QueryEnd, with the session, so the next statement on a shared connection never sees it.
- **Across a version mismatch** (tresor at ACLC 3, acl at ACLC 2, or the reverse), `AclConnection::Reach` refuses
  the connection state. Every call made for a statement on it is then refused ("cannot tell whose statement this
  is"), the node's own included, as before. So tresor's next release goes out with acl's.

## Testing

- `test/sql/attach/audit.test` (acl_stub):
  - a node call with a published trace sends the header and the event carries it;
  - a malformed trace is neither sent nor carried;
  - with nothing published, no trace, as before;
  - the node's write and grant carry the trace;
  - under a session, a publisher of the session alone still has the view's trace go on.
- acl_stub publishes the trace from `acl_stub_traceparent` / `acl_stub_correlation`, with or without a session, as
  ACLC 3 acl does. `SET acl_stub_publish_trace = false` keeps the trace to the view alone.
- `test/sql/attach/actor.test`: the stamp's expected version is 3.
- The end-to-end proof is acl's stand (spec 204): DBeaver's `CREATE USER`, with acl's `admin` event, tresor's
  `write` / `grant` events and tresor-server's audit sharing one trace id.

## Alternatives considered

- **The view's trace only, the node untraced**: the gap itself.
- **A `minted` field on tresor's event**: a contract bump that no consumer needs (above).

## Follow-ups

- Open: acl spec 204 also asks for the correlation id on the wire, an optional `X-Correlation-Id` header (1-128
  characters of `[A-Za-z0-9._:-]`, never trusted). It is a protocol change, waiting for the owner's decision here.
  Until then the correlation id goes on tresor's events only, and `protocol.md` defines no other trace header.
- `ACL_COMMIT` names #368's head: move it to the squash commit on acl's main when #368 merges, before this merges.
