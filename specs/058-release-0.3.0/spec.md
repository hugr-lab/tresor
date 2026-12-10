# Spec 058: tresor 0.3.0 - acl's user context, type-scoped administrators, the statement's correlation id

- **Status**: accepted
- **Date**: 2026-12-10
- **Author**: hugr lab
- **Asked by**: the owner (2026-12-10): release after the hugr-demo run; the version 0.3.0.

## Summary

What 0.3.0 carries since 0.2.0:
- on a duckdb-acl node, a session's lookups are the node's except in acl's user context (specs/056, `acl_connection`
  contract 4, duckdb-ext-common v0.19.0);
- administrators scoped by secret type, and `use` a service gives by its own rules (specs/057);
- `X-Correlation-Id` (specs/055);
- the node's own calls in the statement's trace (specs/054);
- a computed parameter's failure kinds (specs/053);
- DuckDB v2.0.1 (specs/052).

A minor version: these are features, specs/056 changes what a session's statement reads on an acl node, and
specs/057 removes `permissions.create`'s list of name patterns. The protocol stays **version 1**: the additions are
optional (`X-Correlation-Id`, `{"types": [...]}`), as protocol.md's banner allows.

On an acl node 0.3.0 needs duckdb-acl on contract 4; contract versions refuse each other. duckdb-acl is not in the
community repository: it reaches a node built in, with tresor, through hugr-node (main 8e2df95: duckdb-acl 9ca6db9,
tresor 3f5b948, acl-otel 3bdcb00). tresor from community therefore meets no acl it would refuse.

## The stand (hugr-demo, 2026-12-10)

The duckdb-acl session ran hugr-demo on minikube with hugr-platform ab5f774, hugr-node 8e2df95 and tresor-server
0.10.0.

- **The demo's own suite**: 78 checks passed.
- **A session reads with acl's grant alone**: a file-backed view read through the front, served with the node's
  secret on the door's connection (specs/056).
- **An `acl_user_call` in the user's context**: not shown. The demo's Keycloak does not allow the nodes' clients a
  standard token exchange, so no delegation grant was obtained, and in the user's context the lookup found no
  secret. tresor's `session_grant` and `lookup` events report such a refusal, but only to a listener: acl-otel had
  no endpoint on the demo. Platform configuration; the demo checks `tresor.events{kind=session_grant,outcome=error}`
  once it has delegation and an OTLP receiver.
- **A native user signs in at another node**: not shown. hugr-node sets `allow_persistent_secrets = false`, which
  refuses acl's `CREATE USER`, and with it tresor's `CREATE`/`DROP ... IN corp` and `REFRESH auto` of its dynamic
  secrets on the node (as getting-started.md says). hugr-node's decision.

The owner accepted the release with the two not shown: neither failure is in tresor's code. A lookup refused in the
user's context stays "no secret", not an error (the owner's decision): an error there would fail every file
lookup inside an `acl_user_call` while delegation is broken, those that need no tresor secret included.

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
