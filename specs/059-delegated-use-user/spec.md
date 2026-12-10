# Spec 059: under a delegation grant, `use` is the user's own

- **Status**: implemented (#115; tresor-server 0.10.1, its spec 043)
- **Date**: 2026-12-10
- **Author**: hugr lab
- **Asked by**: the owner, here, 2026-12-10, after the hugr-demo run of an `acl_user_call` (specs/058). Chosen of
  three: the user's own grants (this), the user's intersected with the server's, or the protocol unchanged.
- **Amends**: specs/009 (`use` under a grant was the server's own), 056 (the user's context served the node's
  grants through the grant), 057 (a delegated read counted the rules naming the server's principals).

## Summary

Under a delegation grant the service applies the **user's** `use`: the grants to their roles and groups and the
service's rules that name their principals, as for their own login. Nothing granted to the server passes to its
users. Management through a server is unchanged: only for a user who is an administrator, and only the verbs the
service's policy lets that server pass on. On a duckdb-acl node this is what specs/056 meant: in acl's user
context the user's own secrets, everywhere else the node's.

## Problem

On hugr-demo, two secrets with the same scope - `acl_files_node` granted to the nodes' group, `acl_files_analyst_a`
granted to analyst_a's role - and an `acl_user_call` in analyst_a's context: the file server got the node's bearer.
tresor-server's audit named the user as the principal and judged the read by the actor's roles, as protocol.md's
Delegation said ("`use` is the server's own"). So the user's context served the node's secrets through the grant,
the same as outside it, and a secret granted to the user was reachable only from the user's own login. specs/056,
the docs (security.md, embedding.md) and the owner meant the user's own there.

## Design

- **protocol.md, Delegation**: "`use` is the user's own. The user gets exactly what an administrator granted them
  (their grants, and the service's rules that name their principals), as with their own login ... Nothing granted to
  the server passes to its users, and the service passes `use` only through a server it lets act for users." The
  listing under a grant lists what the user may use. A mint's permission and a variable's `use` follow it. A
  paragraph says what a grant lets its server do: use what its user may, until the grant ends; a service lets act
  only servers it trusts with that.
- **The version stays 1.** Delegation is optional (`capabilities.delegation`), and its only client is tresor on a
  duckdb-acl node, which moves with its service. The banner names this one change.
- **The reference server**: `verbs()` under a grant checks the user's principals (it checked the actor's), through
  an actor whose policy lists `use`. At the grant's exchange the tokens it mints ahead are those of the secrets the
  user may use (`mintAtGrant`, which looked at the actor's). `Caller.ActorPrincipals` goes. A refusal under a grant
  is `actor_not_allowed` only when the actor policy does not list the verb; a verb it lists that the user does not
  hold is `no_verb`, as without a grant (protocol.md's Actors says so).
- **The client**: no change. tresor carries the grant; which grants apply is the service's.
- **tresor-server**: the same rule (its spec 043, released in 0.10.1), with its use-by-type rules naming the user's
  principals.

## Enforcement & security

- A server adds none of its rights to a user's: it gets what the user may use, for the user's statements, and only
  through a grant the user's own token was exchanged for.
- A grant lets its server use what its user may until it ends - 8 hours at most in the reference server, revoked
  when the session ends. The server sees the user's exchanged token at the exchange anyway, so the old rule's cap
  ("nothing beyond the server's") held only for an honest server. The service decides which servers may act at all
  (the actor policy) and caps the grant's life.
- On a duckdb-acl node, acl decides where the user's context is (an `acl_user_call` an administrator wrote, a grant
  `AS USER`); everywhere else tresor reads as the node (specs/056).
- A user with no grant gets nothing in the user's context, as before: a native user, one of another issuer, or one
  whose roles hold nothing.

## Testing

- The reference server's Go tests (`delegation_test.go`, `minted_test.go`, `unwrap_test.go`): under a grant the
  user's own secret is served and the node's is `404`; a user without roles gets nothing through the node; a minted
  token is the user's, and one granted to the user only is minted at the exchange and renewed after the subject
  token is gone; the listing and variables are the user's; an actor whose policy lacks `use` passes none (`404`);
  an admin without `use` through a node that passes it gets `no_verb`; management probes through a node that may
  not pass them are `403 actor_not_allowed`.
- `test/sql/reference_server/actor.test` (Keycloak): the demo's case - two secrets with one scope, the node's and
  alice's. As itself the node finds its own; in alice's session, outside acl's user context, the node's; in her
  context, hers, and `corp.secrets()` lists no secret of the node's.

## Alternatives considered

- **The user's intersected with the server's**: no server could reach what it was not granted, but each secret a user
  reads through a server would be granted twice in the service, to the user and to the server - and once more in acl.
- **The protocol unchanged**: the user's context would differ from the node's reading only in what the service makes
  for the caller (a minted token); a secret granted to a user would never be reachable through a server.
