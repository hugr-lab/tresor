# Spec 051: tresor 0.2.0 - computed parameters for every SQL Server backup, SPIFFE, TOKEN_FILE

- **Status**: released (tag v0.2.0 on 4e33888, 2026-11-29); publishing to community in progress
- **Date**: 2026-11-29
- **Author**: hugr lab
- **Asked by**: the owner (2026-11-29): release tresor and tresor-server now; then duckdb-acl, acl-otel and hugr-node
  move their pins. mssql-extension's release is not part of this one.
- **Supersedes**: specs/049 (withdrawn: the 0.2.0 tag was deleted before any publishing)

## Summary

The release specs/049 withdrew, now with specs/050. What it carries since 0.1.1:
- computed parameters (specs/048, 050): `unwrap` for SQL Server 2017-2025 backups - OAEP and PKCS#1 v1.5, RSA
  1024-4096, EKM keys in tresor-server - with the key in the service's own type `tresor_unwrap_key`, a `ref+`
  reference or a KMS;
- a SPIFFE workload's login (specs/046);
- `TOKEN_FILE` (specs/047);
- windows_arm64 builds.

A minor version, because these are features. The version 0.2.0 is reused: its tag existed only on GitHub, nothing was
published from it. The protocol stays **version 1**: the mint additions are advertised by `capabilities.mint` and may
be ignored, as protocol.md's banner allows.

## Why it does not wait for mssql-extension

tresor's code for computed parameters is complete and accepted end to end (below), and it provides the contract
(`secret_compute.hpp`, duckdb-ext-common v0.17.0) any consumer builds on. What the backups' format needs per SQL Server
version is the consumer's, not tresor's: the service unwraps the same 44-byte blob with the same paddings for 2017 as
for 2019.

## Acceptance already run (specs/050)

- The Keycloak conformance run: 136 assertions in 8 files, `mint.test` and `mint_v15.test` included.
- mssql-extension's fixtures (2019, 2022, 2025), 301 reads each in every mode, row for row the same as with local
  keys:
  - through the reference server: computed (A) and delivered (B);
  - through tresor-server: computed with a sealed key, a KMS key and a `ref+` (OpenBao), delivered by value and by
    `ref+`.
- EKM in Azure Key Vault through tresor-server: all nine files give mssql's expected values.
- The service's audit names the padding (v1.5 for 2019 and 2022, OAEP-SHA256 for 2025, OAEP-SHA1 for EKM) and no key.
- Refusals: a revoked `use` in a live session, one `422` for a bad input or an unknown thumbprint, `429`.

## Steps

1. **This PR**: CHANGELOG's *Unreleased* becomes `[0.2.0] - 2026-11-29` (specs/050's entry and the compare links);
   the docs' status and `tresor_version()`'s example say 0.2.0; `description.yml` says `version: "0.2.0"` with the
   computed parameters and the pipelines' new logins in its description. `repo.ref` stays at v0.1.1's commit until
   the tag.
2. **The gate**: CI on main at the merged commit green, macOS included; the Distribution build of main green on every
   platform.
3. **The tag `v0.2.0`** on the merged commit; the Distribution build of the tag; `SELECT tresor_version()` on its
   artifact answers `v0.2.0`. pages.yml snapshots the docs as 0.2.0.
4. **`repo.ref`** becomes the tagged commit's full SHA (a small PR).
5. **Publishing**: a PR to duckdb/community-extensions with the version and `repo.ref`.
6. **After**: tresor-server is released already (v0.9.0 on 3254fed, 2026-11-29, which needs tresor 0.2.0 for computed
   keys); duckdb-acl and acl-otel on duckdb-ext-common v0.17.0
   (046e1ed), and hugr-node on tresor's tag with them, in one step (its header check compares `oidc/include/*` and
   `contracts/*`).

Steps 3 to 5 are outward and cannot be undone: each waits for the owner's word.

## Testing

The gate above; the acceptance is specs/050's.
