# Spec 062: tresor 0.3.1 - a session a service's pool acts in

- **Status**: in preparation - the version PR (this one); the tag on its merged commit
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

The tag does not wait for hugr-node's run of specs/061 (the owner, 2026-12-19). Neither duckdb-acl nor acl-otel is
in the community repository, so tresor from there depends on neither. A node gets all three built in through
hugr-node, which pins them together and runs specs/061 end to end itself: hugr-node #92 (its spec 064: duckdb-acl
83ba6e2, tresor 5368042, acl-otel #67). That run is to show that:
- a pool acting for a user reads the user's secret in a user call;
- after the user's grant is revoked in tresor-server, the next statement is refused;
- tresor's events name the pool.

The gate is tresor's own:
- CI on main green, macOS included: 5368042 passed, the real duckdb-acl 83ba6e2 included;
- the Distribution build of main green on every platform: 5368042 passed, Windows included.

## Steps

1. **This PR**, the plan and the version:
   - CHANGELOG's *Unreleased* becomes `[0.3.1] - 2026-12-19`, with the compare links;
   - the docs' status and `tresor_version()`'s example say 0.3.1;
   - `description.yml` says `version: "0.3.1"`, with the sentence on the statement's trace and correlation id that
     community-extensions #4007 added; `repo.ref` stays at v0.3.0's commit until the tag;
   - specs/058 says 0.3.0 never reached community;
   - `CLAUDE.md`'s line on acting sessions says what specs/061 does: nothing served across statements.
2. **The gate**: as above, and CI green on this PR's merged commit.
3. **The tag `v0.3.1`** on that commit, then the Distribution build of the tag; `SELECT tresor_version()` on its
   artifact answers `v0.3.1`. The GitHub release.
4. **`repo.ref`** becomes the tagged commit's full SHA (a small PR).
5. **Publishing**: community-extensions #4007 (open, asking for a rebuild of 0.3.0) takes the version and `repo.ref`,
   which starts the build there. Then `INSTALL tresor FROM community` is checked on macOS, linux_arm64 (docker) and
   Windows.

Steps 3 to 5 are outward and cannot be undone: each waits for the owner's word.

## Testing

The gate above; specs/061's own tests (`test/sql/attach/acting.test`; CI with the real duckdb-acl 83ba6e2). The
run in hugr-node #92 follows on its own schedule.
