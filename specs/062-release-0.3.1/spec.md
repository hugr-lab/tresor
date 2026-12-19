# Spec 062: tresor 0.3.1 - a session a service's pool acts in

- **Status**: in preparation - the tag waits for hugr-node's run of specs/061 end to end (below)
- **Date**: 2026-12-19
- **Author**: hugr lab
- **Asked by**: the owner (2026-12-19). 0.3.0 never reached the community repository: its build there failed at the
  Windows runners' ccache setup (community-extensions #3959), and a rebuild needs a new `repo.ref`. So 0.3.1 is cut
  from main, with specs/061, and numbered 0.3.1 (the owner's choice).

## Summary

What 0.3.1 carries since 0.3.0:
- a session a service's pool acts in (specs/061, duckdb-acl spec 223):
  - delegation as the user's;
  - nothing served across statements;
  - fails closed in the user's context;
  - the pool named in the audit;
- duckdb-ext-common v0.20.0: `acl_connection` contract 5 and `tresor_audit` 2;
- the protocol's `sign` (specs/060), text only: the client is unchanged.

**On a duckdb-acl node** 0.3.1 needs duckdb-acl on contract 5 (83ba6e2 or later), and an audit consumer built for
`tresor_audit` 2 (acl-otel #67). The versions refuse each other, so an acl on contract 4 refuses this tresor. The
change is a minor version's by the rule of specs/058. The owner chose 0.3.1, and the CHANGELOG states the
requirement. duckdb-acl is not in the community repository: it reaches a node built in, with tresor, through
hugr-node. Everywhere else nothing changes from 0.3.0.

## The gate

Before the tag, specs/061 must work end to end (the rule: release only when it works with its released consumer and
service). The proof is hugr-node #92 (its spec 064: duckdb-acl 83ba6e2, tresor 5368042, acl-otel #67 once merged)
on the demo stand, against tresor-server:
- a pool acting for a user reads the user's secret in a user call;
- after the user's grant is revoked in tresor-server, the next statement is refused;
- tresor's events name the pool (`actor`, `actor_session`) and reach the collector through acl-otel.

## Steps

1. **This PR**: the plan. `CLAUDE.md`'s line on acting sessions also says what specs/061 does: nothing served
   across statements.
2. **The gate**:
   - the run above;
   - CI on main green, macOS included;
   - the Distribution build of main green on every platform.
3. **The version PR**:
   - CHANGELOG's *Unreleased* becomes `[0.3.1] - <date>`, with the compare links;
   - the docs' status and `tresor_version()`'s example say 0.3.1;
   - `description.yml` says `version: "0.3.1"`; `repo.ref` stays at v0.3.0's commit until the tag.
4. **The tag `v0.3.1`** on the merged commit, then the Distribution build of the tag; `SELECT tresor_version()` on
   its artifact answers `v0.3.1`. The GitHub release.
5. **`repo.ref`** becomes the tagged commit's full SHA (a small PR).
6. **Publishing**: community-extensions #4007 (open, asking for a rebuild of 0.3.0) takes the version and `repo.ref`,
   which starts the build there. Then `INSTALL tresor FROM community` is checked on macOS, linux_arm64 (docker) and
   Windows.

Steps 4 to 6 are outward and cannot be undone: each waits for the owner's word.

## Testing

The gate above; specs/061's own tests (`test/sql/attach/acting.test`; CI with the real duckdb-acl 83ba6e2).
