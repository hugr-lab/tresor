# Spec 057: administrators scoped by secret type - and `use` a service gives by its own rules

- **Status**: implemented
- **Date**: 2026-12-10
- **Author**: hugr lab
- **Asked by**: duckdb-acl spec 192 (native users): a node writes its users' secrets, of type `acl_user`, as
  itself and without being a full administrator.
- **Decided by the owner**:
  - 2026-12-09, relayed by acl's session:
    - by type only, never by names (scoping by names is "the most ill-thought-out decision");
    - `whoami` reports no grantees.
  - 2026-12-10, here: "да, делай PR, тест пропускается на эталонном сервере" ("yes, make the PR; the test is skipped
    on the reference server").
  - 2026-12-10, in tresor-server's session:
    - a scoped administrator holds no `grant`;
    - tresor-server's per-type rule is standing (it holds for every secret of the type and is checked on every
      read), not a grant written at creation.
- **Agreed with**: tresor-server's session, which builds the service side (its PR #128).

## Summary

The protocol lets a service make an administrator one of some secret types only. Such an administrator creates,
replaces, annotates and deletes secrets of those types, never others, and grants nothing. `whoami` reports its reach
as `permissions.create: {"types": [...]}`. A service may keep references and computed parameters from it.

A service may also give `use` beyond a secret's grants by rules of its own, for example `use` on a type. Such `use`
shows in a descriptor's `permissions`, never among the secret's grants. tresor shows the types in `corp.whoami()`'s
`can_create`. The leftover "list of name patterns" form of `permissions.create` goes.

## Problem

- A duckdb-acl node keeps its native users in the secrets service, one secret of type `acl_user` per user, written
  as the node. Today that needs the node to be a full administrator, which lets it manage every secret, and to grant
  `use` on each user's secret to the nodes' principal (acl's `acl_nodes_principal`).
- The protocol's `permissions.create` still says "a list of name patterns", from the first draft (2026-09-18).
  specs/009 made the reference server `true`/`false` and refused `policy.create`, but left the sentence, and tresor
  still showed such a list.
- Scoping by names cannot keep a scoped writer off another's lookups. Scoping by type can: a secret of one type is
  never another type's lookup.

## Design

**Protocol** (`website/docs/protocol.md`):
- **Conventions:** a secret's `type` is compared exactly, and a client sends it in lower case. DuckDB compares types
  case-insensitively, and tresor sends and reads them in lower case.
- **Identity:** `permissions.create` is `true`, `false` or `{"types": [...]}`.
- **Descriptor:** for a scoped administrator, the verbs listed may overstate: the service refuses them on a secret
  whose material it may not manage.
- **Permissions**, the scoped administrator:
  - holds `create`, `update`, `delete` and `annotate` on its types only;
  - holds no `grant`, and creates no variables;
  - a replace stays within its types (`403 no_verb`);
  - a service MAY keep references (`ref+…`), computed parameters (`mint+…`) and its own types from it. The limit is
    checked before the value's syntax (`403 no_verb`, whatever the reference), and such a secret is not its to
    manage;
  - a service MAY keep from it a secret of its types that carries a grant, since grants are a full administrator's
    act. Its `update`, `delete` and `annotate` are then `403 no_verb`, or `404` where it holds no verb on the
    secret, and the descriptor does not list them. This was added after the merge of #111: tresor-server's review
    found that otherwise a scoped administrator could replace the material of a secret a full administrator had
    granted to others.
- **The verbs table:** `create` includes the scoped administrator, `use` includes a rule's principals, and `grant`
  is never a scoped administrator's.
- "**`use` comes from a grant, or from a service's rule**"; creating a secret still implies no `use`.
- **Grants:** a service MAY give `use` beyond a secret's grants, by rules of its own (tresor-server: per type).
  - A rule names `role:`/`group:` principals.
  - It holds for every secret it covers, existing ones included, and is checked on every read.
  - Its `use` shows in a descriptor's `permissions`, never among the secret's grants; it is managed where the
    service keeps its rules.
  - "The id is the client's choice" is unchanged.
- **Computed parameters, Writes:** a service MAY keep references from a scoped administrator.
- **Delegation:**
  - the server's own `use` is its grants and the rules that name its principals;
  - a scoped administrator's management passes on within its types.
- **Conformance:** the suite's run gives its clients no `use` by a rule, since the suite checks who holds `use`.

**tresor** (`src/tresor_whoami.cpp`):
- `can_create` is `[*]` for `true`, the types for `{"types": [...]}`, and `[]` otherwise. A list, the removed form,
  also shows `[]`.
- This supersedes specs/002's `can_create` row ("a list as is").
- Nothing else changes: a descriptor's `permissions` is display only (`corp.secrets()`), and a rule's `use` is served
  like a grant's.

**The fake service:**
- alice is a scoped administrator of `http` and `s3`;
- the identities that create nothing send `false`, no longer `[]`.

**Conformance** (gated on `TRESOR_SCOPED_ADMIN_*`, a prefix the Keycloak job's skip check does not forbid). The
reference server has no scoped administrators, so both files skip there; tresor-server's conformance run sets the
variables.
- The suite's scoped administrator administers `http` and logs in as `TRESOR_SCOPED_ADMIN_CLIENT_ID` / `_SECRET`,
  named by the ATTACH's `SECRET`. The conformance client, a full administrator, writes the other type's secret and
  clears what a failed run left.
- `scoped_admin.test`, the normative cases:
  - `whoami` shows `[http]`;
  - it creates `http`, and holds `update` but no `grant`;
  - it annotates;
  - `grant_secret` is refused;
  - `s3` is refused;
  - a replace to `s3` is refused, and the secret is as it was;
  - a replace over another's `s3` secret is refused;
  - no variable;
  - it deletes its own.
- `scoped_admin_limits.test`, the MAY limits (`TRESOR_SCOPED_ADMIN_LIMITS`):
  - a `ref+` create and a `mint+` replace are refused;
  - nothing is written, and the replaced secret keeps its version.

## Enforcement & security

- A scoped administrator cannot plant a secret on another's paths: its secrets are of its types, which only those
  types' lookups pick.
- It cannot widen `use`: it holds no `grant`. Who uses its type is the full administrators' rule.
- The client decides nothing by `can_create` or by a descriptor's verbs. The service refuses, and tresor shows the
  refusal (`PermissionException`, with the service's detail).
- A client of an earlier version (tresor 0.2.0) shows `{"types": [...]}` as `[]`, which is conservative. A list of
  types would have read as name patterns.

## Testing

- `test/sql/attach/person_login.test`: alice's `can_create` is `[http, s3]`.
- The conformance files above, run by tresor-server's CI. In tresor's Keycloak job they skip, by the owner's
  decision.
- The test realm (`server/testdata/keycloak/realm-tresor.json`) has a client of its own for them: `scoped-admin`,
  test credentials only. tresor-server's conformance config makes it an administrator of `http`. The reference
  server's config does not name it.

## Alternatives considered

- **Scoping by name patterns:** rejected by the owner. It cannot keep a scoped writer off another type's lookups.
- **A scoped administrator with `grant`, limited to a list of grantees:** the owner decided against it, because the
  service's rule gives `use` instead.
- **A rule as a grant written at creation** (with the service's id): it would miss existing secrets of the type and
  mix the service's grants with the clients'. A standing rule does neither.
- **A list of types in `create`:** an earlier client would read it as name patterns.
- **`create: true` and a separate types field:** an earlier client would show `[*]`.
- **A `grant_to` field in `whoami`:** the owner decided against it.
- **Scoped administrators in the reference server:** not needed. The feature is optional, and tresor-server runs the
  conformance files.
