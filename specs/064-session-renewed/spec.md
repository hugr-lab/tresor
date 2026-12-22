# Spec 064: a session's renewed token

- **Status**: implemented
- **Date**: 2026-12-22
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 229; found live on AKS with Entra (hugr-platform spec 033). The owner approved the plan
  on 2026-12-22, the refusal for a user's own session included.
- **Goes with**: duckdb-ext-common spec 025 (v0.22.0, ACLC 6: `SessionObserver::OnSessionRenewed`), duckdb-acl spec 229

## Summary

A node acting for sessions makes a new delegation grant when a session's client comes with a newer token, so a user's
secrets last as long as the session does. A session whose grant is over is told so, instead of finding no secret.

## Problem

tresor asked for a session's grant once, at the open, and the grant ends with that token. The session goes on: at 10:55
one opened, at 11:41 its grant ended, at 12:31 `SELECT 1` still ran while `read_parquet('abfss://…') AS USER` failed
with `NoAuthenticationInformation`. tresor had answered "no match", and the azure extension asked without a credential.

## Design

- **A renewal** (`TresorActor::Renewed`) queues an exchange of the new token, made as at the open: the same issuer and
  audience checks, the same `EXCHANGE`. The session's tokens are numbered. A grant is kept only if the session
  holds none, or one of an older token.
- **Several at once.** A session is without a grant only when the last of its running exchanges ended without one.
- **The swap.** The held grant serves until the new one is there; then the new one replaces it and the old one is
  revoked. When the renewal gives no grant, the held one serves to its own end.
- **A session whose grant ended**, was refused by the service, or never came, waits for the new one as at the open, up
  to `SESSION_GRANT_WAIT` from the renewal.
- **A 401 on a replaced grant** (`TresorActor::Rejected` compares it with the held one) does not touch the new one: the
  call is made once more with it. A 401 refuses before anything is done, so a write is repeated safely. A 401 while the
  newer token's exchange runs waits for that one.
- **Nothing left behind.** An older token still queued is wiped when a newer one comes or the session closes. An
  exchange that ends after the close, or after a newer token's grant, has its grant revoked.
- **The session's views stay**: the user is the same, and each secret keeps its own time limit. They go when the
  service refuses the grant, as before.
- **A grant that is over is said** in the user's context, for a user's own session as for one a pool acts in
  (specs/061): the lookup throws "has expired - connect again", or "the service no longer accepts … - connect again".
  A session that never had a grant (a native user, another issuer, a failed exchange) still finds nothing there.
- **The audit**: `session_grant` gains the detail `renewed`; a renewal without a grant is `failed`, as at the open.

A session opened before the catalog acted for sessions has no grant, and a renewal does not give it one. A quack
session's client cannot renew its token: it connects again, which the refusal says.

### Protocol

No request or response changes. `protocol.md`, *Acting for a user*: a server that receives a newer token of the user
makes a new grant and revokes the old one. Central revocation ends the grants; the user's newer token makes another, as
a new session would.

## Enforcement & security

- acl announces only a token it verified in full, of the same principal, with a later `exp`: a renewal gives what a new
  session at that moment would.
- The token is copied once, into the job, and wiped after the exchange. No event or error carries it or a grant.
- **Behaviour change**: once a session's grant is over, every lookup in its user's context throws, also for a path no
  secret covers. "No match" let duckdb take the node's own secret for the user's statement, or read without one.
- **Version mismatch**: an acl of contract 5 is refused by `Reach`, and the other way round. tresor, duckdb-acl and
  acl-otel take v0.22.0 together.

## Testing

`test/sql/attach/session_renewed.test`, with `acl_stub_renew`:
- a grant that expired: the refusal, the empty listing, the node's lookups untouched, then the session back after a
  renewal;
- the swap, with the old grant revoked at the service; a renewal the IdP refuses, with the held grant still serving;
- a grant refused while the newer one is on its way, and one replaced while a statement runs with it;
- a close during a renewal and a renewal during the first exchange: the service holds no grant too many;
- a renewal of a session never heard of; no token or grant in the log.

`actor.test`: a refused grant refuses the lookup.

Live, by duckdb-acl's e2e on 2026-12-22 with tresor-server v0.11.3:
- **Keycloak**: a session past its first token, a renewal in time and after the end, a read while renewing, the refusal
  over quack.
- **Entra on AKS**, Flight sessions: the exchange and the revoke fell inside a long read, which ended whole; after the
  first token's end the renewed session read on, and the other was refused until it sent a new token. The node's own
  secrets worked throughout; no token in the logs.
- **Not tested live**: a pool acting for a person across a renewal, quack on Entra, the `renewed` audit event at a
  collector, and whether that long read repeated a call after a 401.

## Alternatives considered

- **Revoke the old grant after a delay**: no 401 to handle, but a grant that lives longer than it is needed, and a
  timer.
- **Refuse only paths the user's secrets cover**: the list may never have been fetched when the grant ends.

## Follow-ups

- A session closed while its own statement runs: that statement's later lookups still find nothing, as before.
- A user's own session's first statement during an outage of the service still answers "no match" (specs/061).
