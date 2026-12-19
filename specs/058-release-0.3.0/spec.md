# Spec 058: tresor 0.3.0 - acl's user context, type-scoped administrators, the statement's correlation id

- **Status**: released (tag v0.3.0 on 09c2aac, 2026-12-10); never published in community - its build there failed
  at the Windows runners' ccache setup (community-extensions #3959); 0.3.1 goes there instead (specs/062)
- **Date**: 2026-12-10
- **Author**: hugr lab
- **Asked by**: the owner (2026-12-10): release after the hugr-demo run; the version 0.3.0.

## Summary

What 0.3.0 carries since 0.2.0:
- on a duckdb-acl node, a session's lookups are the node's except in acl's user context (specs/056, `acl_connection`
  contract 4, duckdb-ext-common v0.19.0);
- administrators scoped by secret type, and `use` a service gives by its own rules (specs/057);
- under a delegation grant, `use` is the user's own, never the server's (specs/059, the protocol's Delegation);
- `X-Correlation-Id` (specs/055);
- the node's own calls in the statement's trace (specs/054);
- a computed parameter's failure kinds (specs/053);
- DuckDB v2.0.1 (specs/052).

A minor version: these are features, specs/056 changes what a session's statement reads on an acl node, and
specs/057 removes `permissions.create`'s list of name patterns. The protocol stays **version 1**: the additions are
optional (`X-Correlation-Id`, `{"types": [...]}`), as protocol.md's banner allows, and the removed form changes
nothing anyone sees - no service has sent it since specs/009, and a client of 0.2.0 shows `{"types": [...]}` as `[]`.

On an acl node 0.3.0 needs duckdb-acl on contract 4; contract versions refuse each other. duckdb-acl is not in the
community repository: it reaches a node built in, with tresor, through hugr-node (main 8e2df95: duckdb-acl 9ca6db9,
tresor 3f5b948, acl-otel 3bdcb00). tresor from community therefore meets no acl it would refuse.

## The stand (hugr-demo, 2026-12-10)

The duckdb-acl session ran hugr-demo on minikube with hugr-platform ab5f774, hugr-node 8e2df95 and tresor-server
0.10.0.

- **The demo's own suite**: 78 checks passed.
- **A session reads with acl's grant alone**: a file-backed view read through the front, served with the node's
  secret on the door's connection (specs/056).
- **A native user signs in at another node**: refused at first - hugr-node set `allow_persistent_secrets = false`,
  which refuses acl's `CREATE USER`, and with it tresor's `CREATE`/`DROP ... IN corp` and `REFRESH auto` of its
  dynamic secrets on the node (as getting-started.md says). hugr-node #70 (6dcc695) keeps the switch on and points
  `secret_directory` under /dev/null, so local_file holds nothing. On a second run with that build, `CREATE USER`
  wrote the user into tresor, the node read it back through tresor-server's `acl_user` use rule, and the user
  signed in at a node of another group.
- **An `acl_user_call` in the user's context**: shown on tresor-server 0.10.1, after the run had shown specs/059.
  - First, the demo's Keycloak did not allow the nodes' clients a standard token exchange, so no delegation grant
    was obtained, and in the user's context the lookup found no secret.
  - With the exchange allowed, the remaining failure was duckdb-acl's: a client without a cookie gets a session per
    call, and that session closed while its result still streamed. tresor revoked the session's grant on the close,
    as it should, before the call ran. The fix is duckdb-acl's and comes to hugr-node with its next re-pin.
  - With duckdb-acl's fix (hugr-node f530acb, acl c231e63) and the exchange allowed (hugr-platform 0b55b4a), the
    call ran in the user's context through the grant - and read with the node's secret. tresor-server judged the
    delegated read by the node's roles, as protocol.md's Delegation then said ("`use` is the server's own"). The
    owner chose the user's own grants instead: specs/059, in this release.
  - On hugr-node f530acb with the realm allowing the exchange, every session obtained its grant (no `session_grant`
    failure), the native user's sign-in at another node and the read with acl's grant alone passed again, and
    tresor's events reached the collector through acl-otel.
  - tresor's `session_grant` and `lookup` events report such a refusal, but only to a listener: acl-otel had no
    endpoint on the demo. The demo checks `tresor.events{kind=session_grant,outcome=error}` once it has delegation
    and an OTLP receiver.
  - **On tresor-server 0.10.1** (the hugr-node session's run: hugr-node c19809c with duckdb-acl c231e63 and
    tresor 3f5b948's code, hugr-platform 7703cc0 with the exchange allowed, tresor-server upgraded in place by helm):
    analyst_a's `acl_user_call` read the test's file server with analyst_a's own secret (`use` granted to
    `role:analyst_a`), and the call's `AS USER` routing held. analyst_b, with no secret of its own, got the file
    server's `401`: in its user context no http secret matched the scope, and the node's secret (granted to
    `group:hugr-nodes`) was not used. The three nodes' logs show no unanswered revocation ("did not answer the
    revocation"), since their start, the tresor-server rollout included. After a restart of the nodes (acl-otel's
    settings), a second run passed the same way, and tresor's events reached the collector: grants obtained and
    revoked, analyst_a's lookups, logins. analyst_b's call has none: no secret of its own matched the scope, so no
    material was fetched, no `lookup` event is told, and no error. The users' nodes also served a load test of
    cookieless per-call sessions; the collector had 1789 `obtained` against 6959 `revoked`, while tresor-server saw
    6975 `POST` and 6975 `DELETE /v1/delegations`. A session that ended while its grant was being obtained shows only
    `revoked`: the grant is revoked unused, and `obtained` is not told (tresor_actor.cpp).

After the first run the owner accepted the release with the native user's sign-in and the user's context not yet
shown: nothing failed in tresor's code. Whether the tag waits for tresor-server's side of specs/059 and a run that
shows the user's context end to end is the owner's call. A lookup refused in the user's context stays "no secret", not
an error (the owner's decision): an error there would fail every file lookup inside an `acl_user_call` while
delegation is broken, those that need no tresor secret included.

The owner had the tag wait for tresor-server's side of specs/059. tresor-server released it as 0.10.1 (its spec 043,
covered by its own tests; its conformance pin moved to tresor 4175293), and the owner said release (2026-12-10). The
tag goes on main after the PR that records this (CHANGELOG: tresor-server 0.10.1), not on #114's commit. The demo's
run of the user's context on 0.10.1 passed the same day (above); hugr-platform's chart still pins 0.10.0 until the
duckdb-acl session moves it. The extension's code is 3f5b948's, so hugr-node f530acb and later need no tresor re-pin.

## Steps

1. **This PR**: CHANGELOG's *Unreleased* becomes `[0.3.0] - 2026-12-10` and the compare links; the docs' status and
   `tresor_version()`'s example say 0.3.0; `description.yml` says `version: "0.3.0"` and names type-scoped
   administrators. `repo.ref` stays at v0.2.0's commit until the tag. `ACL_COMMIT` moves to duckdb-acl 9ca6db9, the
   commit hugr-node ships, so CI's actor runs against it.
2. **The gate**: CI on main at the merged commit green, macOS included; the Distribution build of main green on every
   platform.
3. **The tag `v0.3.0`** on the merged commit; the Distribution build of the tag; `SELECT tresor_version()` on its
   artifact answers `v0.3.0`. pages.yml snapshots the docs as 0.3.0.
4. **`repo.ref`** becomes the tagged commit's full SHA (a small PR).
5. **Publishing**: a PR to duckdb/community-extensions with the version and `repo.ref`.
6. **After**: hugr-node may move its tresor pin to the tag; the extension's code is 3f5b948's.

Steps 3 to 5 are outward and cannot be undone: each waits for the owner's word.

## Testing

The gate above; the stand above; each spec's own tests.
