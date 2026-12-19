# Spec 061: a session a pool acts in - delegation as the user's, nothing served across statements

- **Status**: implemented (accepted 2026-12-19)
- **Date**: 2026-12-19
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 223 (a service's pool runs a statement as its user) and duckdb-ext-common spec 023
  (`Principal::actor`, `AclSessionView::statement`; ACLA 5 / ACLC 5 / TRSA 2). The owner, 2026-12-19: delegation and
  the user's context work under impersonation from the first version; tresor keeps no cache for impersonated calls -
  "доступ может утекать" ("access may leak"); for the user it is stateless - the user's context lives inside the
  user's statement.

## Summary

duckdb-acl spec 223 lets a service's pool session run statements as its users: each call carries the user's token,
and acl decides the statement as the user's on the pool's connection. For each user of a pool session acl keeps a
record in its session map - no connection, no state - whose `principal.actor` names the pool (ext-common spec 023);
this spec calls it an **acting session**. For tresor it is a session: the observer gets the user's token at its open,
exchanges it and holds a delegation grant (specs/008, platform spec 019), and a call in the user's context bound to it
resolves the user's secrets through it (specs/056, 059). What differs: it lives as long as the pool keeps acting for
that user, and the pool is a service, not the user. So tresor serves nothing it fetched for an acting session to
another statement, and its audit names the pool.

## Problem

- tresor caches per acl session (`acl_views`, one `View` per session: the descriptor list - refreshed after 30 s;
  static material - 300 s, kept until the next fetch; variables - 30 or 300 s; a mint's value - its `cache_ttl`, up to
  a day, specs/048) for the session's life. A user's own session lives as long as the user's connection. An acting
  session lives as long as the pool acts for the user, so a change of the user's rights or grant would be served
  stale for minutes (a mint for up to a day) to the pool's next calls for that user.
- tresor's audit names the session's user (`user`, `acl_session`) and never who acted for the user.

## Design

### Which sessions

`AclSessionView::principal.actor` not empty (and `SessionOpenInfo::principal.actor` at the open) - an acting session.
Read through `Reach` as today; tresor takes duckdb-ext-common v0.20.0 together with acl (ACLC 5, TRSA 2).

### Delegation, and how long it lives

As for any session (specs/008): at `OnSessionOpen` the actor exchanges the user's token (platform spec 019's rule: the
node's client must be in the token's audience - a service that exchanged its user's token for the nodes asks for that
audience too) and asks for a grant whose `ttl` is the token's `exp`; the grant is revoked at `OnSessionClose`.

An acting session's grant must not die before the session: acl spec 223 ends the record at its token's `exp` (judged
on every use) - the pool's next call carries a fresh token and opens a new record, so a new exchange and a new grant.
A grant that failed (an exchange refused, a 401) stays failed only until then. Cost: an exchange and a grant per user
per token lifetime (Keycloak's default: 5 minutes), made at the user's first call in it - whether or not the call
reads a user's secret.

### Use and management

specs/056 as written: `USE` is the user's only on a connection acl marks the user's context (a user call's); every
other lookup is the node's. Management (`corp.secrets()`, a write, a drop - `MANAGE`) goes through the grant on any
connection the session is published on - for a pool's statement acting as the user, that is the user's management.
Whether such a function is callable at all is acl's (the user's `secrets` capability, acl spec 082).

### Nothing served across statements

An acting session's views are the **statement's**: keyed by (the acting session, `AclSessionView::statement` - acl's
id of the decided statement, the same on every connection its work runs on: the pool's, a user call's bind and
execution, a scalar call per chunk, a call script; ext-common spec 023), held in the storage beside `acl_views`
(`acting_views`) - never in `acl_views` (`ViewOf` does not insert an acting session there):
- within the statement a view serves as today (a glob's thousand file opens look a secret up once; a per-chunk call
  reads the list and the material once);
- a view is never served to another statement: a lookup of the session's next statement wipes the older views and
  starts empty;
- the session's close wipes its views - the last statement's view stays in memory until then, or until the session's
  next statement, never served (no sweep by age: the owner, 2026-12-19);
- every invalidation that walks `acl_views` walks `acting_views` too (`ForgetSession`, `GrantRejected`,
  `ResetCaches` - a logoff -, `Invalidate`, `InvalidateVariable`), and `Serves()` judges an acting view as it judges a
  session's, so a running statement stops being served the moment its session closes, its grant is rejected or the
  login changes;
- per storage: a node may attach several tresor catalogs, each with its own map.

### Fails closed

In the user's context, an acting view whose list cannot be fetched (the service unreachable, nothing listed yet)
**throws** - it never answers "no match", which would let duckdb fall through to another storage's secret (the node's
memory or `local_file`). The node's view and a user's own session keep today's behaviour.

### Audit

`TresorAuditEvent` gains `actor` - the pool's principal in the form `principal` and `user` use
(`subject:<issuer>|<sub>`) - and `actor_session` - the pool session's ops id; both empty off an acting session. A
layout change: **TRSA 1 → 2**, shipped in duckdb-ext-common v0.20.0 with spec 023 (R6: tresor's contract, changed by
this spec). The actor's `Entry` keeps them from `SessionOpenInfo`, so `session_grant` events carry them too; the
`tresor` log type gains the two columns; acl-otel (`FillTresorAttributes`) renders them once it re-pins.

## Enforcement & security

- A session is an acting one only by acl's word (`principal.actor`, set by acl from the pool session it verified):
  nothing a client sends makes one.
- tresor serves nothing fetched for an acting session to another statement, another session, the pool or the node.
  What it keeps between statements is the grant (until the session ends) - tresor-server keeps what it minted under it
  (spec 059). duckdb's external file cache (GLOBAL, on by default) holds bytes a user call read with the user's
  credentials, revalidated per open - acl spec 207's known limit, unchanged here.
- Fails closed: a failed grant refuses the user's context; an unreachable service throws in the user's context. (A
  connection state of another contract version is refused as today, as "no match": an acting catalog never meets one,
  since acting for sessions needs acl's contract 5.)
- Cost: an acting session's statement pays a list and a material fetch per secret it uses (and a mint per dynamic
  secret) - once per statement, not per chunk.

## Testing

- `acl_stub` gains an actor and a way to open and close a record with a token, and a statement id.
- C++ (the fake service, as specs/008 / 056 test it):
  - an acting session's lookup in a user call: once within a statement across a per-chunk call and a bind / execution
    pair; again in the next statement; a mint with `cache_ttl` minted again the next statement;
  - a revoked grant refuses the next statement; a close / logoff / grant rejection during a statement stops it being
    served;
  - MANAGE on the pool's connection goes through the grant and caches nothing past the statement;
  - the service unreachable in the user's context - an error, never another storage's secret;
  - a record's token expiring: the next record (a fresh token) gets a new grant;
  - the node's view and a user's own session still cache as today.
- Audit: `actor` / `actor_session` on lookups and on `session_grant`; none on an own session's.
- hugr-node e2e (with acl spec 223): a pool acting for a user reads the user's secret in a user call; after the
  user's grant is revoked in tresor-server the next statement is refused. On the stand (below) the read passed; the
  revoke ran as the user's `use` revoked (the next statement answers nothing), not as the grant dropped, which
  acting.test covers.

## As built

- `Caller` carries `acting`, `actor` / `actor_session` and `statement` (from `AclSessionView::principal.actor` and
  `::statement`), and `fail_closed` - an acting session's USE through the grant, i.e. the user's context. The
  storage keeps `acting_views` (session -> statement -> `View`); `ViewOf`, `Serves()` and every invalidation take an
  acting caller there (`Caller::PerStatement()`), never to `acl_views`. Creating a statement's view drops the
  session's views of lower ids; a lower id arriving late (a statement still running beside a newer one) gets a view
  of its own, dropped by the next newer one.
- An acting session's work published with no statement id (0) is refused through the grant: nothing could be kept
  apart for it.
- Fail closed (`NoList`): no view (no grant, a refused or failed one, the record ended, the login changed), the list
  failing with nothing listed - also during the 5-second backoff after a failed list -, a refused grant on the list or
  on the material, the login logged off. `duckdb_secrets()` (`AllSecrets`) lists nothing of the service's instead of
  throwing: a listing sends duckdb to no other secret. A refusal is audited once per session, as before.
- A lookup of an acting session outside the user's context is the node's (specs/056) and its event names the pool
  too. The actor's `Entry` and jobs keep a `SessionWho` (user, actor, actor_session), so every `session_grant` event
  carries them.
- Tests: `test/sql/attach/acting.test` with `acl_stub`'s actor (`acl_stub_actor*`: a session opened then is a
  record, its statements publish the pool), `acl_stub_statement` and `acl_stub_audit_last(kind, true)`; the fake
  counts the acting realms' lists and fetches (`delegated_lists`, `delegated_fetches`, `node_fetches`), and serves
  `/_acting_down`, `/_acting_up` and `/_revoke_grants?user=`. Checked to fail without the fix: views per statement
  off - the next statement is served the first one's list and material, a revoked grant's next statement still
  answered, a mint reused across statements; fail closed off - a revoked grant's next statement and an outage both
  answer the node's `memory` secret.
- After the review (2026-12-19):
  - `Snapshot` holds the view past its fetch lock (`hold`): a view dropped meanwhile - its next statement, its close,
    a refused grant - no longer leaves a locked mutex freed under the lookup.
  - A view dropped by its session's next statement while its list was fetched is marked `superseded`, and that list
    is served to its own statement once, uncached, as `MaterialOf` serves a material - not fetched again, and never
    "the session is over" for a statement that is not - while the session is still served: a close or a refused
    grant meanwhile drops the session's entry, and the lookup is refused as before. A lookup that finds its view
    being fetched by another and dropped meanwhile takes the view that serves now, as the first check does. Two
    newer statements dropping a statement's views in both rounds still end in "the session is over" (a pool running
    many statements of one user at once).
  - A write while a view's first list is fetched no longer answers its empty list ("no match", for any caller): the
    fetched list is served to that lookup, uncached.
  - In the user's context, a material's `403` other than `no_verb` (`actor_not_allowed`: the delegation refused) is an
    error, not "no match" (acting.test, with the fake's `/_acting_refuse_material`; without the fix the lookup
    answered the node's `local_lake`).
- Not covered by a test: two statements of one session at once (a lower id arriving late, `superseded`), a write
  during a first list, `Invalidate` / `InvalidateVariable` on `acting_views`, variables, and the views' drop at a
  close or a grant rejection during a statement - the tests' refusals there come from the grant (`GrantFor`), which
  refuses before any view is looked at. Also: a logoff during a statement (a node acting for sessions logs in as a
  service, which `tresor_logoff` refuses); `ResetCaches` drops `acting_views` with `acl_views`.
- `scripts/ci/acl_checkout.sh`'s `ACL_COMMIT` is duckdb-acl #398's merge (83ba6e2, spec 223; duckdb-ext-common
  v0.20.0, ACLC 5): the real-acl run takes the stamps from there.

## The stand (hugr-platform demo, 2026-12-19)

The hugr-node e2e ran on hugr-platform's demo. The setup:
- **The stand:** minikube (arm64), hugr-platform #98 (branch `charts-node-v0.6.6`), its check `test/demo/lib/actas.sh`.
- **Versions:**
  - hugr-node v0.6.6 (duckdb-acl 83ba6e2, tresor 5368042, acl-otel 77ea53c, duckdb-ext-common v0.20.0);
  - tresor-server 0.11.1;
  - Keycloak 26.6.4;
  - the OpenTelemetry Collector contrib 0.166.0.
- **The nodes** attach tresor as `hugr_tresor` with `ACT_FOR_SESSIONS`.
- **The pool** is a client-credentials principal with the role `mcp_pool`, allowed to act for users of the roles
  `analyst_a` and `analyst_b` (`ALTER ROLE mcp_pool SET ACT FOR ROLES (...)`).
  - It works through hugr-front on durable Flight sessions, the users' tokens in `x-acl-act-as`.
  - A run opens two pool sessions: a probe, and one for all the steps.
- **The secret** is `actas_a` (http, scope `https://files.actas.example/`), granted `use` to `role:analyst_a` in
  tresor-server.
- **The user call** is `demo.my_secret(url)` = `acl_user_call('SELECT name, storage FROM which_secret($1, ''http'')',
  acl_arg(1))`.

The check ran twice on the same stand and passed both times.
- **The user's secret, read in a user call:**
  - acting for analyst_a, `demo.my_secret` answers `actas_a | hugr_tresor`;
  - acting for analyst_b on the same pool session, it answers nothing;
  - acl refuses the pool acting for admin;
  - the pool on its own is refused by acl (`no access to object "demo.orders"`).
- **A revoke, seen by the next statement:**
  - `owner.revoke_secret('actas_a', 'role:analyst_a')` was run while the pool session stayed open;
  - the session's next statement acting for analyst_a answers nothing, with no wait for a TTL;
  - the session's other reads (`demo.orders`) still answer.

  This is the user's `use` revoked: the next statement answers nothing. The user's delegation grant dropped in
  tresor-server, after which the next statement is refused, was not run there; acting.test covers it.
- **The pool in the events, at the collector through acl-otel:**
  - `session_grant` `obtained` and `lookup` carry `tresor.actor` (the pool's `subject:`) and `tresor.actor_session`.
  - Per pool session, `tresor.actor_session` is the same on both events. It equals acl's `acl.actor.session` on that
    session's statements: the pool session's ops id.
  - Each steps session told one `lookup`, for analyst_a's read. A call that found nothing (analyst_b's, or analyst_a's
    after the revoke) fetched no material, and told no `lookup`.
  - No `revoked` had come when the events were read. The check ends without closing its session, so its acting
    records end, and their grants are revoked, at the idle timeout.

tresor-server's own audit names the node's client (`client:system:serviceaccount:hugr:hugr-node-a`), not the pool (the
first follow-up below).

## Alternatives considered

- **No delegation under impersonation**: the user's context would not work as the user's - the owner's requirement.
- **A view per connection, wiped at its QueryEnd**: a user call's bind, execution, each chunk of a scalar call and
  each call script is a query of its own - a fetch (and a mint) each time; and the existing invalidations would not
  reach those views.
- **A shorter cache lifetime** (seconds): still serves a revoked right for that long, across statements.

## Follow-ups

- tresor-server's delegation request names the node's client and the user; naming the pool too (its audit) is a
  protocol change there.
- A user's own session's first statement during an outage answers "no match" as today; the same fail-closed rule for
  it is a separate change.
