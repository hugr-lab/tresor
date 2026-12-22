# Spec 063: acting for sessions with the session's own token (`EXCHANGE 'none'`)

- **Status**: implemented
- **Date**: 2026-12-22
- **Author**: hugr lab
- **Asked by**: users' access to Azure storage from duckdb-acl's user context. The owner, 2026-12-22: the mint starts
  from the user's token, not the platform's.
- **Goes with**: tresor-server spec 050 (`issuers[].sessions`), hugr-platform spec 033

## Summary

A node acting for sessions may send a session's token to the service as it is, instead of exchanging it first. The
service, configured for the nodes' audience, exchanges it for what the user's secrets name. On Entra this is the only
way for a node that logs in as a managed identity.

## Problem

`ACT_FOR_SESSIONS` exchanges the session's token for one meant for the service, as the node's own client. Entra lets
only the application a token was issued for exchange it, and a managed identity is no such client: a node on AKS or
Container Apps cannot act for its Entra users, unless every node group's identity is made a credential of the nodes'
API application (20 at most).

## Design

- **`EXCHANGE 'none'`** beside `token_exchange` (the default) and `on_behalf_of`, on `ATTACH` and
  `act_for_sessions()`. The actor's worker posts the session's token as `subject_token` and makes no request to the
  IdP. `ParseExchange` returns an enum; `ActorOptions`, `LoginRequest` and the two callers carry it.
- **Any service login**: with `none` the node needs no client at the IdP, so a `managed_identity` login acts too,
  beside `client_credentials` and `federated`. A person's login still does not.
- **`EXCHANGE_AUDIENCE`** is what the session's token must be meant for, checked before it is sent (a JWT whose `aud`
  lacks it is not sent, and the grant fails with that reason; nor is an opaque token, which names no audience). It is required with `none`: the operator names the one
  audience whose tokens leave the node. `EXCHANGE_SCOPE` with `none` is refused.
- **Unchanged**: the token's issuer must be the service's login's; the grant, its ttl, the renewal of the node's own
  login, the revocation at the session's end, spec 061's acting sessions, the audit (`session_grant`).
- `act_for_sessions()` reports `exchange = none` and the audience. An ATTACH with other options than the running ones is
  refused as today.

### Protocol

`protocol.md`, *Acting for a user*: the subject token is a person's access token for the service **or for the servers
that act for people, when the service is configured to take it**. Such a token is taken by the exchange only, and is
never a login to the service. "Must keep it no longer" is the server's; what the service keeps is its own matter, as
today. No route, field or version changes.

## Enforcement & security

- **What leaves the node** is a token that opens the node's doors as the user until its `exp`. It goes to the attached
  service only (the API its discovery names, as every call), over https (`INSECURE_HTTP` stays loopback only), and only because the operator wrote `none` with the
  audience: neither the service nor its discovery can ask for it.
- A service that does not take the audience answers 401: no grant, and the user's own secrets stay refused, as when an
  exchange fails.
- The token is wiped after the request, as the exchanged one is; it is in no log, no error, no audit event.

## Testing

- `test/sql/attach/session_token.test`: `none` without `EXCHANGE_AUDIENCE`, with `EXCHANGE_SCOPE`, with
  a person's login - refused; a `managed_identity` secret accepted with `none` and refused without; the reported row.
- The same file, against the fake service: the subject token received is the session's own, and the fake
  IdP saw no exchange; a token of another audience and one of another issuer are not sent (the service saw nothing);
  a 401 leaves the user's secrets refused and the node's own working.
- Conformance: unchanged (the option is the client's).

## Alternatives considered

- Choosing `none` by itself when the login is a managed identity: a user's token would leave the node because of how
  the node logs in, not because the operator said so.
- Sending the token when the service's discovery asks for it: a service, or whoever alters its discovery, must not
  pick where tokens go (the rule of `ActingOptions`).
