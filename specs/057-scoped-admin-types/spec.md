# Spec 057: administrators scoped by secret type - and grants a service makes by its own rules

- **Status**: implemented
- **Date**: 2026-12-10
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 192 (native users): a node writes its users' secrets, type `acl_user`, as itself,
  without being a full administrator. The owner decided on 2026-12-09/10 (relayed by acl's session, and confirmed
  here: "да, делай PR, тест пропускается на эталонном сервере" - "yes, make the PR; the test skips on the reference
  server"):
  - A scoped administrator is scoped by secret type only, never by names: scoping by names is "the most
    ill-thought-out decision".
  - `whoami` reports no grantees.
  - tresor-server grants `use` on creation by per-type rules (its own feature).
  The text was agreed with tresor-server's session, which builds the service side (its spec 041, reworked).

## Summary

The protocol lets a service make an administrator one of some secret types only. Such an administrator holds the
management verbs on secrets of those types and nowhere else, and `whoami` reports its reach as
`permissions.create: {"types": [...]}`. A service may limit it further (whom it gives `use` to, what material it
writes), and may grant `use` on a new secret by rules of its own. tresor shows the types in `corp.whoami()`'s
`can_create`. The leftover "list of name patterns" form of `permissions.create` goes.

## Problem

- A duckdb-acl node keeps its native users in the secrets service, one secret of type `acl_user` per user, written as
  the node. Today that needs the node to be a full administrator, which lets it manage every secret.
- The protocol's `permissions.create` still says "a list of name patterns", from the first draft (2026-09-18).
  specs/009 made the reference server `true`/`false` and refused `policy.create`, but left the sentence, and tresor
  still showed such a list. Scoping by names cannot keep a scoped writer off another's lookups. Scoping by type can: a
  secret of one type is never another type's lookup.

## Design

- **Protocol** (`website/docs/protocol.md`):
  - **Conventions:** a secret's `type` is compared exactly, and a client sends it in lower case. DuckDB compares
    types case-insensitively, and tresor sends and reads them lowered.
  - **Identity:** `permissions.create` is `true`, `false` or `{"types": [...]}`.
  - **Permissions:** a scoped administrator.
    - It holds `create`, `update`, `delete`, `annotate` and `grant` on its types only, and creates no variables.
    - A replace stays within its types (`403 no_verb`).
    - A service MAY limit whom it gives `use` to, what it writes (`ref+…`, `mint+…`), what it manages, and its own
      types (`403 no_verb`).
    - A descriptor's management verbs may overstate (the write decides).
  - **The verbs table:** the `create` row includes the scoped administrator.
  - **Computed parameters, Writes:** a service MAY keep references from a scoped administrator.
  - **Grants:**
    - A service MAY grant `use` on a new secret by rules of its own, on creation only (the `201`), never on a
      replace. Such a grant is ordinary, and its id is the service's (tresor-server: `rule-<rule id>`).
    - "The id is the client's choice" now reads: for a grant a client makes.
  - **Delegation:** a scoped administrator's management passes through a server the same way, within its types.
- **tresor** (`src/tresor_whoami.cpp`): `can_create` is `[*]` for `true`, the types for `{"types": [...]}`, and `[]`
  otherwise. A list, the removed form, also shows `[]`. specs/002's `can_create` row ("a list as is") is superseded.
- **A service's grants** need nothing new in tresor:
  - `grant_secret` finds a principal's grant by principal and reuses its id, so a rule's grant to that principal is
    replaced, not doubled;
  - `revoke_secret` removes it;
  - a write resets every connection's listing, so a rule's `use` shows at the next lookup.
- **The fake service:** alice is a scoped administrator of `http` and `s3`.
- **Conformance:** `test/sql/conformance/scoped_admin.test` and `scoped_admin_limits.test` are gated on
  `TRESOR_SCOPED_ADMIN_*`, a prefix the Keycloak job's skip check does not forbid. The reference server has no scoped
  administrators, so both skip there; tresor-server's conformance run sets the variables.
  - The suite's scoped administrator:
    - administers type `http`;
    - may give `use` to `TRESOR_SCOPED_ADMIN_GRANTEE`;
    - logs in as `TRESOR_SCOPED_ADMIN_CLIENT_ID` / `_SECRET`, named by the ATTACH's `SECRET`.
  - `scoped_admin.test` (normative):
    - whoami `[http]`;
    - it creates `http`, with the management verbs;
    - `s3` is refused;
    - a replace to `s3` is refused, and the secret is as it was;
    - a replace over another's `s3` is refused;
    - no variable;
    - `use` to its grantee.
  - `scoped_admin_limits.test` (the MAY limits, `TRESOR_SCOPED_ADMIN_LIMITS`): `use` to another principal, a `ref+`
    value and a `mint+` value are each refused.

## Enforcement & security

- A scoped administrator cannot plant a secret on another's paths: its secrets are of its types, which only those
  types' lookups pick.
- The client decides nothing by `can_create` or by a descriptor's verbs. The service refuses, and tresor shows the
  refusal (`PermissionException`, with the service's detail).
- A client of an earlier version (tresor 0.2.0) shows `{"types": [...]}` as `[]`, which is conservative. A list of
  types would have read as name patterns.

## Testing

- `test/sql/attach/person_login.test`: alice's `can_create` is `[http, s3]`.
- The conformance files above, run by tresor-server's CI. In tresor's Keycloak job they skip, by the owner's decision.

## Alternatives considered

- **Scoping by name patterns:** rejected by the owner. It cannot keep a scoped writer off another type's lookups.
- **A list of types in `create`:** an earlier client would read it as name patterns.
- **`create: true` and a separate types field:** an earlier client would show `[*]`.
- **A `grant_to` field in `whoami`:** the owner decided against it. acl takes its grantee from no field: the
  service's rules grant.
- **Scoped administrators in the reference server:** not needed. The feature is optional, and tresor-server runs the
  conformance files.
