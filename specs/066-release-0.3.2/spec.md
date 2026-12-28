# Spec 066: tresor 0.3.2 - sessions on a node, on Entra too

- **Status**: released (tag v0.3.2 on 41e3b12, 2026-12-22); published in community (2026-12-23,
  community-extensions #4060)
- **Date**: 2026-12-22
- **Author**: hugr lab
- **Asked by**: the owner (2026-12-22), who chose the number 0.3.2 and publishing to community.

## Summary

What 0.3.2 carries since 0.3.1:
- `EXCHANGE 'none'`: a session's own token sent to the service as it is (specs/063);
- a session's renewed token makes a new grant, and a session whose grant is over is told so (specs/064);
- a service's session gets a grant as a person's does (specs/065): protocol and reference server, not the extension;
- duckdb-ext-common v0.22.0: `acl_connection` contract 6.

**On a duckdb-acl node** it needs duckdb-acl on contract 6 (e6b2ff5 or later) and acl-otel #69; an acl on contract 5
refuses it. Both reach a node, with tresor, through hugr-node. Without duckdb-acl nothing changes from 0.3.1.

## The gate

- Live, by the duckdb-acl session on 2026-12-22, on AKS with Entra and on Keycloak: specs/063 and 064. For specs/065
  Entra only, with tresor-server's spec 054 built from its branch, released the same day as
  tresor-server v0.11.4.
- CI (macOS and the real duckdb-acl included) and the Distribution build green on the tagged commit.

## Steps

1. **The version PR**: CHANGELOG, the docs' version, `description.yml`'s `version`.
2. **The gate** on its merged commit.
3. **The tag `v0.3.2`** there, then the Distribution build of the tag; `SELECT tresor_version()` on its artifact
   answers `v0.3.2`. pages.yml snapshots the docs as 0.3.2. The GitHub release.
4. **`repo.ref`** becomes the tagged commit's full SHA (a small PR).
5. **Publishing**: a PR to duckdb/community-extensions with the version and `repo.ref`. After its merge `INSTALL tresor
   FROM community` is checked on macOS, linux_arm64 (docker) and Windows.
