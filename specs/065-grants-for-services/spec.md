# Spec 065: delegation grants for a service's session

- **Status**: implemented
- **Date**: 2026-12-22
- **Author**: hugr lab
- **Asked by**: tresor-server spec 054; found live on AKS with Entra. The owner decided on 2026-12-22: for tresor an
  application acts as a user does.

## Summary

A service (an ETL job) that opens a session on a node gets a delegation grant for it, as a person does.

## Problem

- The protocol took a person's token only. An application that signs in to a node had its grant refused (`422`), so a
  secret granted to its role could not be read there.
- The rule did not hold anyway: Keycloak's token exchange drops the claim that marks a service (`client_id`), so a
  service's exchanged token already passed for a person's.

## Design

- **The subject** is a person or a service. Its grant works as before: the subject's own `use`, and management only
  where the subject is an administrator and the policy lets the server pass the verb.
- **The actor's own token** stays refused (`422`).
- **Tokens minted under a service's grant**: Keycloak refuses a refresh token for a service, so the reference server asks
  again without one, and mints anew while the subject token lives.
- **A service's name on Keycloak** is read from `client_id`, not the default `azp`: when a client keeps `client_id`
  through the exchange, `azp` is the node, and the service would carry the node's `client:`.
- The extension sends the same requests and does not change.

## Enforcement & security

- A grant gives a node the rights of a subject that brought its own token there, and nothing more, whoever it is.
- A service that is an administrator manages through a node, as a person does, where the policy passes those verbs. On Keycloak it
  must be one by a role: the exchange usually drops `client_id`, and `client:` with it.
- **Version mismatch**: an older service answers `422` for a service's token.

## Testing

- Go: a service's grant (its own secret, not the node's; a write refused, and passed for an administrator through a node
  that may); the actor's own token refused; a
  token minted for a service without a refresh token, and again when it ends; an exchanged token that kept `client_id`
  does not carry the node's `client:`.
- `test/sql/reference_server/actor.test`, `minted.test`: a service's session on real Keycloak, the token exchanged by the node.

## Alternatives considered

- **Refuse another server that may act for users**, with a problem type of its own (tresor-server spec 054's draft): its
  grant would carry only its own rights, as any service's. After Keycloak's exchange its token does not tell it is a
  server, so the refusal would not hold either.
