---
sidebar_position: 6
title: Security model
---

# Security model

## What a role can protect — and what it cannot

On a person's machine the DuckDB process is theirs: whatever their role lets the service hand over,
they can read — from memory, or from `duckdb_secrets()` when redaction is not locked. A role on a
**static** secret therefore protects it only from people who lack the role; anyone who holds `use`
effectively holds the secret.

That is why the service, not the client, is where protection lives, and why tresor leans on two
things beyond roles:

- **Dynamic, personal credentials** for people: a tagged STS session, a temporary database user, a
  token issued on the user's behalf. The resource sees the person, the audit trail names them, and
  revoking the person at the identity provider revokes the access.
- **Use without seeing**, through a server: an administrator grants a secret to a server's role, and
  the server uses it for its users' statements while they never receive it. The production password
  stays on the server. A use through a user's delegation grant is audited under the user's name; a
  use the server makes as itself, under the server's, joined to the user by the statement's trace.
- **Only administrators manage.** Users do not create or share secrets in the service, so nobody
  but an administrator can put a secret where others' lookups find it (no planting).
  - An administrator scoped to some secret types writes only secrets of those types, which no other type's lookup
    picks. It grants nothing, so it cannot widen who uses them.
  - A service may keep references from it (tresor-server does): a reference is resolved with the service's own
    identity, so it could reach what other administrators keep.

## What a server must never do

A server acting for users **never adds its own authority** to a user's request. Every call it makes
in a user's name carries the user's delegation grant. The service answers with the user's own grants,
as for their own login, never the server's (specs/059), and passes management through only for a
user who is an administrator, where its policy allows. A grant lets the server use what its user may
until the session ends, so a service lets act only servers it trusts with that. The user's roles are
those of the grant's exchange: when you offboard someone, also revoke their grants
(`DELETE /v1/delegations?subject=…`).

On a duckdb-acl node, tresor decides per statement, by what acl publishes on its connection (specs/056):
- **Management in a session's statement goes through the session's grant, or is refused.** This covers writes,
  grants, `corp.whoami()` and `corp.secrets()`. It never falls back to the node.
- **A lookup gets the user's own secrets only where both hold:** acl marks the connection the user's context (a call
  an administrator wrote in `acl_user_call`, or a reader granted `AS USER`, duckdb-acl spec 207), and the catalog acts
  for sessions. There it goes through the grant, or gets nothing. It never falls back to the node, whether the grant
  is pending, failed or revoked, or the user has none (a native user, a user of another identity provider). Once a
  session's grant is over (expired, or refused by the service), its lookups there are errors, not "no match"
  (specs/064).
- **Every other lookup is the node's, as for any client.** That covers a door's connection, DuckLake's data files,
  attached sources, a reader granted the ordinary way, and a catalog that does not act for sessions. The session stays
  on tresor's events and the statement's trace goes to the service, so the service's log joins acl's audit, which
  names the user.
- A lookup made without a connection (a background refresh), or on an internal connection some extension opens, runs
  as the node.
- **A session a service's pool acts in** (duckdb-acl spec 223; a session is one only by acl's word, never a
  client's) is decided the same way, and **keeps nothing between statements** (specs/061). The list, the material
  and the computed values it fetches through the grant serve the statement that asked and no other. In the user's
  context it **fails closed**: a lookup tresor cannot answer is an error, never "no match". "No match" would let
  DuckDB take the node's own secret for the user's statement. That covers an unreachable service, a refused grant
  and an ended session.

The node's secrets are kept from users by **acl's function gate, not by the credentials**. A user
who could name the node's paths directly (`read_parquet`, `COPY`, `ATTACH`, a replacement scan, any
extension's URL-fetching function) would read them with the node's grants. Keep acl's `readers`
category closed to users; it is closed by default.

On a server, lock the configuration so users cannot widen what the process reveals:
`allow_unredacted_secrets = false`, `lock_configuration = true`, and no `CREATE SECRET` for
principals (the policy layer's job).

## What the client never does

- write secret material to disk — the storage is persistent **in the service**, not locally;
- log or emit secret material, tokens, session handles or delegation grant ids — audit events carry
  names, verbs and outcomes only;
- send a user's identity-provider token anywhere but to the service it was issued for (`aud`) — a
  session's token acting for a user goes only to the identity provider that issued it, to be
  exchanged. The exchanged token goes to the service only if its `aud` names the audience the node
  pinned. The exception is the operator's to make: with `EXCHANGE 'none'` the session's own token goes
  to the service as it is, if it names `EXCHANGE_AUDIENCE` and is from the node's own issuer. Until it
  expires it opens the nodes as the user, to the service too, at the API address
  its discovery names. Neither the service nor its discovery can turn this on. tresor overwrites its copies once the grant arrives. That is best effort: transport
  buffers are not in its hands.

## Certificates

tresor verifies the certificate of every https endpoint it calls: the service, the identity
provider, a revocation. There is no switch to turn that off; `INSECURE_HTTP` allows cleartext http to
loopback only. For a service or an identity provider whose certificate comes from a private CA, set
DuckDB's `ca_cert_file` (httpfs's setting): `SET GLOBAL ca_cert_file = '/etc/ssl/corp-ca.pem'`. The
one setting covers tresor's whole trust, on both clients (specs/030):

- **the built-in client** (`tresor_http_client = 'builtin'`, the default) trusts the file's
  certificates **in addition to** the system's roots, so a node reaches a public identity provider
  such as Entra and a private service at once. A file that cannot be read, or holds no certificate,
  fails the request. An attached catalog keeps the file it attached with, for its renewals, calls and
  the actor's exchanges; `tresor_login`, `tresor_web_login`, `tresor_web_token` and `tresor_logoff` read it when
  they run;
- **DuckDB's client** (`tresor_http_client = 'duckdb'`, httpfs) uses the file **instead of** the
  system's roots, as for any other httpfs request: there the file must hold the public roots too
  where a public endpoint is called. It reads the global value only - set it with `SET GLOBAL`.

## DuckDB's sandbox

`SET enable_external_access = false` stops tresor's own requests as it stops DuckDB's: the service, the
identity provider, a revocation, on either HTTP client (specs/036). An attached catalog asks the service
no more - a secret not fetched yet is refused, one already fetched is served from memory until it
expires - and neither a new `ATTACH` nor `tresor_login` reaches anything. To keep tresor working in a
sandbox, name its endpoints before turning external access off, as for any URL DuckDB may reach:

```sql
SET allowed_directories = ['https://secrets.corp.example/', 'https://login.corp.example/'];
SET enable_external_access = false;
```

- Name every host tresor calls: the service, and each endpoint the IdP's discovery names (token, device,
  revocation - some IdPs serve them from another host than the issuer). A `managed_identity` login needs
  `http://169.254.169.254/` (or `IDENTITY_ENDPOINT`'s host); a GitHub Actions federated login, the host of
  `ACTIONS_ID_TOKEN_REQUEST_URL`.
- `allowed_directories` matches by prefix: give a host (or a path) ending in `/`, spelled as the URL spells
  it - an explicit `:443` or another case does not match. `allowed_paths` names exact URLs, query included,
  so it rarely fits tresor's requests.

The same sandbox already bounds the files a login reads (`ASSERTION_FILE`, `PRIVATE_KEY_FILE`).

## Logins

- People log in directly with the identity provider — authorization code with PKCE and a loopback
  redirect, or a device code (with PKCE too where the identity provider advertises it, as Keycloak does). The secrets service is not a login hub: other servers (a DuckDB node
  behind a gateway, a data platform) need identity-provider tokens too, and one login mints them for
  each audience.
- Services log in with their own credentials — client credentials, a private-key JWT, a federated
  workload assertion, an Azure managed identity, or a token they hold (`FLOW 'token'`) — never with a
  stored person's token. In a web application the page logs the person in and hands the login over
  (`tresor_web_login`), or hands over the access token it holds for the service and each renewed one
  (`tresor_web_token`): kept in memory only, refused when it names another audience or issuer, and the
  application's refresh token never reaches tresor.
- **A person's refresh token is kept in the OS credential store** (specs/012), and only that: never
  a file, never an access token, never a service's credential. It goes to its identity provider only,
  both for a refresh and for a revocation.
  - The store protects it from other OS users and from a copied disk. It does not protect it from
    another process of the same user.
  - On macOS the item belongs to the program that stored it (`duckdb`, `python3`). Any script that
    program runs reads it without asking; another program has to ask first.
  - A login is kept per service (issuer, client, service). Two services behind one identity provider
    and public client could ask for each other's scope, so tresor never refreshes one service's login
    for another: a new service always gets a login of its own.
  - On Linux the Secret Service provider decides where the collection lives. KeePassXC may keep it
    in a synced file.
  - On macOS the login keychain file travels with a backup.
  - If this is too much for you, use `REMEMBER false`, `tresor_keychain = 'off'` or
    `TRESOR_KEYCHAIN=off`.
