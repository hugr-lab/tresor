# Spec 049: tresor 0.2.0 - computed parameters, SPIFFE, TOKEN_FILE, for DuckDB 2.0.0

- **Status**: withdrawn (2026-11-28) - the tag v0.2.0 was deleted before any publishing; a release comes once
  computed parameters work end to end (see *Withdrawn*)
- **Date**: 2026-11-28
- **Author**: hugr lab
- **Asked by**: the owner (2026-11-28), after specs/048 merged and its end-to-end check with mssql-extension passed

## Summary

The second feature release, run by specs/039's checklist. What it carries since 0.1.1:
- a value the service computes for the caller (specs/048), whose first use is mssql-extension's encrypted backups;
- a SPIFFE workload's login (specs/046);
- `TOKEN_FILE` (specs/047);
- windows_arm64 builds.

It is a minor version because these are features. The protocol stays **version 1**: specs/048's additions
(`capabilities.mint`, `operations`, `public`, the mint resource) are advertised in discovery and may be ignored by a
client or a service, as protocol.md's banner allows.

## Steps

1. **This PR**:
   - CHANGELOG's *Unreleased* becomes `[0.2.0] - 2026-11-28`, with specs/048's entry and the compare links;
   - the docs' status and `tresor_version()`'s example say 0.2.0;
   - `description.yml` says `version: "0.2.0"` and adds two lines to its extended description: computed parameters,
     and SPIFFE and the token file among the pipelines' logins. `repo.ref` stays at v0.1.1's commit until the tag.
2. **The gate** (039 item 4):
   - CI on main at the merged commit is green, macOS included (it runs on push);
   - `scripts/ci/test_keycloak.sh` with real duckdb-acl (`acl_checkout.sh`) passes;
   - `make wasm_eh` built by hand loads in DuckDB-wasm (`scripts/ci/test_wasm.sh`);
   - the Distribution build of main is green on every platform.

   Already checked for 048:
   - the Keycloak conformance run, including `mint.test`;
   - tresor-server's conformance run against tresor main f6cbfd0, 126 assertions, none skipped;
   - the end-to-end read of mssql's `enc_sample.bak`, `tde_sample.bak` and `tde_sample_xpress.bak` through the
     reference server (2026-11-28): mssql-extension feat/087 against tresor built at its DuckDB pin; the rows match
     the reads with local keys, and a revoked `use` is refused before any mint.

   Already checked live for 046 and 047: `scripts/live/spiffe_keycloak.sh` (a SPIFFE workload's login to Keycloak),
   and the live check against SPIRE and tresor-server 0.8.5 (9958f06). Not re-run: no login code changed since.
   Entra's live checks (`scripts/dev/entra_live.sh`) are not re-run either: 046 and 047 add login sources and do not
   change the existing flows.
3. **The tag `v0.2.0`** goes on the merged commit, and then the Distribution build of the tag runs:
   `SELECT tresor_version()` on its artifact must answer `v0.2.0`. pages.yml then snapshots the docs as 0.2.0.
   If the tag is later than 2026-11-28, that date moves in CHANGELOG and here.
4. **`repo.ref`** becomes the tagged commit's full SHA (a small PR, as for 0.1.1).
5. **Publishing**: a PR to duckdb/community-extensions updating `extensions/tresor/description.yml`, with the version
   and `repo.ref` set to that SHA. Their CI builds DuckDB v2.0.0 (d54cbbe, our pin), where the tests that need a
   service skip on `require-env`. There is no `ref_next`.
6. **After publishing**, tell the mssql-extension and tresor-server sessions. hugr-node re-pins to the tag's commit
   in its own session.

Steps 3 to 5 are outward and cannot be undone: each waits for the owner's word.

## What depends on others

Computed parameters are complete in tresor, but no release uses them end to end yet:
- **The consumer**: mssql-extension's spec 087 (branch feat/087-computed-keys) builds on duckdb-ext-common v0.17.0 and
  is not released.
- **The production service**: tresor-server's mint (its #113, spec 039) is not in a tag yet. Its first version serves
  only a sealed key; a key referenced in a KMS is a later phase.

Today the reference server serves it, from PEM files. Publishing tresor first is the order these need: mssql's
community build can rely on a tresor in community that provides the contract. The descriptor and CHANGELOG
therefore describe what tresor does, and claim neither a released consumer nor KMS keys.

## Testing

The gate above.

## Withdrawn (2026-11-28)

The owner withdrew the release: no half-finished release. Computed parameters were in the client, but no release used
them end to end. mssql-extension's consumer (its spec 087) and tresor-server's mint were unreleased, and the protocol's
`unwrap` was OAEP only, so SQL Server 2017-2022 backups (PKCS#1 v1.5) could not be read at all.

What was undone:
- The tag v0.2.0 (on 3be179e, a GitHub-only tag; no GitHub Release, no community PR) was deleted.
- The docs were redeployed, so their root is 0.1.1 again.
- The repo.ref PR (#98) was closed.
- CHANGELOG is back to *Unreleased*; the docs and description.yml say 0.1.1.

The review's text fixes stay: no KMS claim, README, the audit's vocabulary.

The next release waits for:
- specs/050 (v1.5 in `unwrap`);
- the consumer and the service released with it;
- an agreed acceptance run on 2017-2025 backups through tresor-server, both directly and under a duckdb-acl session.

The version number will be decided then.
