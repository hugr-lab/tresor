# Spec 061: a session a pool acts in - delegation as the user's, nothing kept between statements

- **Status**: draft
- **Date**: 2026-12-19
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 223 (a service's pool acts for its users) and duckdb-ext-common spec 023
  (`Principal::actor`, ACLA 5 / ACLC 5). The owner, 2026-12-19: delegation and the user's context work under
  impersonation from the first version; tresor keeps no cache for impersonated calls - "доступ может утекать"
  ("access may leak").

## Summary

duckdb-acl spec 223 lets a service's pool session run statements as its users: each call carries the user's token,
and acl decides the statement as the user's on the pool's connection. For each user of a pool session acl keeps a
record in its session map - no connection, no state - whose `principal.actor` names the pool (ext-common spec 023);
this spec calls it an **acting session**. For tresor it is a session like any other: the observer gets the user's
token at its open, exchanges it and holds a delegation grant (specs/008, platform spec 019), and a call in the user's
context bound to it resolves the user's secrets through it (specs/056, 059). One thing differs: it lives as long as
the pool keeps acting for that user, and the pool is a service, not the user. So nothing tresor fetched for an acting
session outlives the statement that fetched it, and tresor's audit names the pool.

## Problem

- tresor caches per acl session (specs/008: the descriptor list, the material; 018: variables; 048: a mint's value by
  `cache_ttl`) for the session's life, and the life of a user's own session is the user's connection. An acting
  session's life is the pool's use of it: a user whose last agent call was minutes ago still has the material of the
  user's secrets in the node's memory, served to the next call the pool makes for that user, after the service may
  have changed the user's rights or the grant's.
- tresor's audit names the session's user (`user`, `acl_session`) and never who acted for the user.

## Design

### Which sessions

`AclSessionView::principal.actor` (and `SessionOpenInfo::principal.actor` at the open) not empty - a session a pool
acts in. Read through `Reach` as today; a build of ACLC 4 refuses ACLC 5 and the other way round (ext-common spec 023),
so tresor takes duckdb-ext-common v0.20.0 together with acl.

### Delegation

As for any session (specs/008): at `OnSessionOpen` the actor exchanges the user's token (the IdP the token names;
platform spec 019's rule - the node's client must be in the token's audience, so a service that exchanged the user's
token for the nodes must ask for that audience too) and asks for a grant; the grant's `ttl` follows the session; it is
revoked at `OnSessionClose`. specs/056 holds: the grant is used only on a connection acl marks the user's context;
everywhere else the node's secrets.

### Nothing kept between statements

An acting session's `View` (its descriptor list, materials, variables, mints) is the **statement's**: one per
connection a statement of the session runs on with the user's context (a user call's connection - the only place its
secrets are the user's, specs/056; several calls of one statement run on connections of their own, in parallel), made
at that statement's first lookup, wiped when it ends - tresor's own `ClientContextState::QueryEnd` on that connection.
Within the statement it serves as today (a glob's thousand file opens look a secret up once). So:
- a service-side change of the user's rights or of the grant shows at the user's next statement;
- nothing of the user's is in the node's memory between the pool's calls;
- a mint's `cache_ttl` (specs/048) is not honoured past the statement.

The node's own view and a user's own session are unchanged.

### Audit

`TresorAuditEvent` gains `actor` - the pool's principal, `<issuer>|<subject>` (as `principal` names a login), and
`actor_session` - the pool session's ops id; both empty off an acting session. A layout change: **TRSA 1 → 2**, shipped
in duckdb-ext-common v0.20.0 with spec 023 (R6: tresor's contract, changed by this spec). acl-otel renders them.

## Enforcement & security

- A session is an acting one only by acl's word (`principal.actor`, set by acl from the pool session it verified):
  nothing a client sends makes one.
- Fails closed: a connection state of another contract version is refused (as today); a grant that failed refuses the
  user's context (specs/008).
- The cost is a service call per secret per statement for an acting session, instead of per list refresh / material
  lifetime. A pool's statements are an agent's - few, each a request already.

## Testing

- C++ (the fake service, as specs/008 / 056 test it): an acting session's lookup in a user call calls the service
  again in the next statement, and once within one statement; a revoked grant refuses the next statement; a mint with
  `cache_ttl` re-mints the next statement; the node's view and a user's own session still cache.
- The audit events of an acting session carry `actor` / `actor_session`; an own session's carry none.
- hugr-node e2e (with acl spec 223): an MCP-like pool acting for a user reads the user's secret in a user call, and
  after the user's grant is revoked in tresor-server the next statement is refused.

## Alternatives considered

- **No delegation under impersonation**: the user's context would not work as the user's - the owner's requirement.
- **No cache at all, even within a statement**: a read of many files looks the secret up per file - a service call per
  file open.
- **A shorter cache lifetime** (seconds): still serves a revoked right for that long, and still holds the user's
  material between calls.

## Follow-ups

- tresor-server's delegation request names the node's client and the user; naming the pool too (its audit) is a
  protocol change there.
