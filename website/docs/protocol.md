---
sidebar_position: 4
title: Protocol — duckdb-secrets/1
---

# The `duckdb-secrets/1` protocol

:::info Version 1
This is version 1 of `duckdb-secrets`, normative since tresor 0.1.0 (2026-10-22). An addition that
a client or a service may ignore - an optional field, an optional resource a service advertises in
its discovery - keeps the version; any other change is a new version. One change kept it: since
2026-12-10 `use` under a [delegation grant](#delegation) is the user's own, no longer the server's
(tresor specs/059) - a rule of the optional delegation only, whose one client acts for a duckdb-acl
node and moves with its service.
:::

A **secrets service** is any HTTPS server that implements this page. How it stores secrets, how it
models policy and how it maps identity-provider claims to roles are its own business — the protocol
fixes only what a client sees.

## Conventions

- Transport: HTTPS, JSON bodies (`application/json`). A client may speak plain http to a service
  on the **loopback** interface when its user explicitly asks for it (development, tests), and never
  otherwise.
- Authentication: `Authorization: Bearer <access token>`, issued by an OIDC provider the service
  declares in its discovery document. The service verifies the token itself — signature against the
  issuer's JWKS, `iss`, **`aud`** (the token must be issued *for this service*), expiry.
- Errors: RFC 9457 `application/problem+json`, with a `type` from the list in [Errors](#errors).
- A **principal** is a string with a conventional prefix: `role:<name>`, `group:<name>`,
  `subject:<issuer>|<sub>`, `client:<client_id>` (a service, or a server acting as an actor). How
  claims map to principals is the service's business. Only `subject:` identifies a caller. The other
  prefixes name something a caller holds: a `client:` name is shared by every token of that client,
  and, across issuers, by same-named clients. Ownership and identity are therefore always
  `subject:`.
- Names of secrets are compared exactly. A client sends them in one canonical form (tresor: lower
  case, as DuckDB compares secret names case-insensitively). A service whose store compares otherwise
  (SQL Server's trailing spaces, a case-insensitive collation) still compares exactly.
- A secret's `type` is compared exactly too. A client sends it in lower case (tresor does: DuckDB compares secret
  types case-insensitively, as names).
- A service **MAY** refuse, with `422 invalid_secret`, a secret's name or a grant's id that:
  - is empty, or longer than 200 characters;
  - is not UTF-8;
  - begins or ends with whitespace;
  - holds a control character.

  A client never creates one (tresor refuses it at `CREATE PERSISTENT SECRET`, before the request). A
  service that accepts such names lets them be read, dropped and granted as any other. Any other name
  is the service's to accept.
- Bodies: a client sends only the fields listed here. A service may refuse unknown fields with
  `422 invalid_secret`.
- **Unknown is ignored, absent is off.** A client ignores a response field, a capability, a flow, a
  permission or an error `type` it does not know; a capability that is absent means `false`. A field
  added to a request after version 1 is sent only to a service whose discovery advertises it. This is
  what lets version 1 grow by additions (the banner above).
- Every error is a problem document, including an unknown route or method (`404 not_found`).
- **Browsers.** A client may run in a web page (tresor in DuckDB-wasm), so its requests are
  cross-origin. A service meant for such pages **SHOULD** answer CORS for the origins it trusts, on
  every route its discovery included:
  - a preflight (`OPTIONS`) allowing the methods above and the request headers `Authorization`,
    `Content-Type`, `Accept`, `Delegation`, `If-Match`, `If-None-Match`, `traceparent` and
    `X-Correlation-Id`;
  - `Access-Control-Allow-Origin` with the page's origin (never `*` with credentials; a client sends
    no cookies) and `Access-Control-Expose-Headers: ETag`.

  A service that answers no CORS still serves every other client.

## Discovery

`GET {base}/.well-known/duckdb-secrets` — **no authentication**.

```json
{
  "protocol": "duckdb-secrets/1",
  "api": "https://secrets.corp.example",
  "issuers": [
    {
      "issuer": "https://idp.corp.example/realms/main",
      "client_id": "duckdb",
      "scopes": ["openid", "offline_access"],
      "audience": "duckdb-secrets",
      "human_flows": ["authorization_code", "device_code"],
      "service_flows": ["client_credentials", "private_key_jwt", "token_exchange", "federated", "managed_identity"]
    }
  ],
  "capabilities": {"write": true, "annotate": true, "dynamic": true, "delegation": false, "variables": false,
                   "mint": false, "keys": false}
}
```

- `api` — the absolute base URL the resource paths below are appended to (they carry the version:
  `{api}/v1/whoami`). It is at least as secure as the discovery request (https, unless both are
  loopback http).
- `issuers` — every identity provider the service accepts. A client continues with the issuer's own
  `/.well-known/openid-configuration` (RFC 8414: the document's `issuer` must match). With several
  issuers, the **user names one**. A client does not pick one by list order, since that would choose
  an identity for them.
- `human_flows` / `service_flows` — the login flows the service expects clients to use with this
  issuer. When present, a client attempts no others. The service flows are:
  - `client_credentials` (a client secret);
  - `private_key_jwt` (client credentials, the client proving itself with a signed assertion,
    RFC 7523);
  - `federated` (client credentials with an assertion its platform issued: a Kubernetes
    service-account token, GitHub Actions' OIDC token);
  - `managed_identity` (a token from the Azure platform's own identity endpoint, for `audience`);
  - `token_exchange` (a server acting for users, [Delegation](#delegation)).
- `scopes` — what a person's login requests. A service's client-credentials login requests them
  without `openid` and `offline_access`, unless it is configured with its own.
- `audience` — the `aud` the service requires. Making the issuer put it into tokens requested with
  `scopes` is identity-provider configuration (a client scope, an application ID URI). Clients do not
  send it, unless `audience_parameter` is true.
- `audience_parameter` — optional, `false` when absent. When `true`, a client sends
  `audience=<audience>` on the authorization, device and client credentials requests to this issuer.
  Some identity providers (Auth0) choose a token's audience from that parameter, not from their
  configuration. The field puts the audience in the service's hands, like `scopes` already does;
  a client trusts it no further. A server acting for users does not take the discovery's audience
  as proof when this is set: it pins the exchange audience itself.
- `client_id` — a **public** client for people (authorization code with PKCE, loopback redirect).
- `capabilities.write`, `capabilities.annotate` — whether the service accepts [writes](#secrets) and
  comments (`PATCH`). Informational: a client sends a write regardless and acts on the answer
  (`403 no_verb`), as for any verb.
- `capabilities.dynamic` — whether the service may serve [dynamic secrets](#dynamic-secrets).
  Informational: a client reads each descriptor's `dynamic`.
- `capabilities.delegation` — whether the optional [delegation](#delegation) resources exist.
  Grants are not optional in version 1.
- `capabilities.variables` — whether the optional [variables](#variables) resources exist. Absent
  means `false`.
- `capabilities.mint` — whether the service serves [computed parameters](#computed-parameters).
  Absent means `false`: a client never calls the mint route, and refuses a material with a computed
  parameter.
- `capabilities.keys` — whether the service makes and keeps [signing keys](#signing-keys) (the
  `/keys` resources). Absent means `false`: a client never calls the `/keys` routes, and the service
  refuses `mint+sign://generate` (`422 invalid_secret`).

## Identity

`GET /v1/whoami` →

```json
{
  "issuer": "https://idp.corp.example/realms/main",
  "subject": "7f9c…",
  "name": "alice@corp.example",
  "roles": ["role:analysts", "group:sales"],
  "actor": null,
  "expires_at": "2026-09-18T17:00:00Z",
  "permissions": {"create": false}
}
```

A service **MAY** include `name`: who the subject is, for people to read - a user name, an email or a
full name, as the token says it (for example, the reference server: `preferred_username`, else `name`,
else `email`). It is not trustworthy: a user can often change it at the identity provider, and an
email may be unverified. A client **MUST NOT** use it to identify the caller, key anything by it
(remembered logins, ownership) or decide anything by it; a service **MUST NOT** grant, own or audit by
it. Identity, ownership and the audit go by `subject`; grants go by roles and groups. Absent when the
token carries none (a service's, often); under delegation it is the user's.
`actor` is set when the call is made by a server on a user's behalf ([delegation](#delegation)).
`roles` lists the caller's principals other than its `subject:` (`role:`, `group:`, and `client:`
for a service). `permissions.create` is `true` (any secret or variable), `false`, or `{"types": ["<type>", …]}`:
the secret types a [scoped administrator](#permissions) may create.

## Secrets

| Method | Path | Meaning |
| --- | --- | --- |
| `GET` | `/v1/secrets[?type=<type>]` | descriptors the caller may see — **without material** |
| `GET` | `/v1/secrets/{name}` | one secret **with material** — requires `use` |
| `PUT` | `/v1/secrets/{name}` | create or replace (see [Conditional writes](#conditional-writes)) |
| `DELETE` | `/v1/secrets/{name}` | delete — requires `delete` |
| `PATCH` | `/v1/secrets/{name}` | `{"comment": "…"}` — requires `annotate` |
| `POST` | `/v1/secrets/{name}/mint` | a [computed parameter](#computed-parameters) from the caller's input — requires `use` |
| `GET` | `/v1/secrets/{name}/keys` | the [signing keys](#signing-keys) of a secret — requires `update` (`capabilities.keys`) |
| `POST` | `/v1/secrets/{name}/keys` | rotate: a new signing key — requires `update` (`capabilities.keys`) |
| `DELETE` | `/v1/secrets/{name}/keys/{key}` | retire a signing key, destroyed — requires `update` (`capabilities.keys`) |

**Values are the type's.** What a secret's params may hold is the business of the application that
owns its type (the DuckDB extension that registers it). Neither a service nor a client checks a
value by its content: a service stores what it is given. A service checks only the values of its
own types (below), and what a computed parameter's operation requires
([Computed parameters](#computed-parameters)).

### Descriptor

```json
{
  "name": "crm_ro",
  "type": "mssql",
  "provider": "config",
  "scope": ["mssql://crm.corp.example"],
  "comment": "Read-only access to the CRM database",
  "owner": "subject:https://idp.example/realms/corp|8f1c2d3e-…",
  "created_at": "2026-09-01T10:00:00Z",
  "updated_at": "2026-09-10T08:30:00Z",
  "version": "7",
  "dynamic": false,
  "permissions": ["use"]
}
```

A client lists descriptors (no material) and fetches material only for the secret its lookup
picks. It may cache material; a dynamic secret's no longer than its `expires_at`.

`permissions` lists the verbs **the caller** holds on this secret, and is always a list (possibly
empty): `["use"]` for a user whose roles are granted it (or whom a [rule](#grants) gives it), the
management verbs for an administrator. For a scoped administrator they may overstate. A secret of its type whose
material it may not manage ([Permissions](#permissions)) lists them, and the service refuses them.

A descriptor carries no parameters: a consumer that must choose among several secrets of a type
(a backup key by the certificate a backup names) takes those of the longest scope that matches, as
DuckDB's lookup does, fetches each and checks its material. A caller allowed to fetch a secret may read it.

**A service's own types.** A service MAY keep secrets of types of its own, that serve the service
itself and never a client: tresor-server's `tresor_service_login`, and `tresor_unwrap_key`
([`unwrap`](#unwrap)). Such a secret is never listed, and a read of its material is `404` as for a
missing one. Its grants are the type's: a `tresor_unwrap_key` refuses any (`422 invalid_secret`), and
a `tresor_service_login`'s `use` lets a caller use the login through `mint+login://`. A replace never changes a secret's
type into or out of such a type (`422 invalid_secret`). An administrator writes, replaces,
annotates and drops it as any other.

### Material

`GET /v1/secrets/{name}` adds:

```json
{
  "params": {
    "host": "crm.corp.example",
    "user": "crm_reader",
    "password": {"type": "VARCHAR", "value": "…"},
    "port": {"type": "INTEGER", "value": 1433},
    "extra_http_headers": {"type": "MAP(VARCHAR, VARCHAR)", "value": {"X-Tenant": "sales"}}
  },
  "redact_keys": ["password"],
  "expires_at": null
}
```

- A parameter that only the [mint](#computed-parameters) serves holds, in `params`, the service's
  reference to the operation that computes it, instead of its value: a backup key's
  `"private_key": "mint+unwrap://…"` (a `VARCHAR`), served as stored. The reference names what
  computes it and holds nothing secret; a generated parameter's reference (`mint+login://…`) is the
  service's to resolve and never served so. The form is reserved: a `VARCHAR` a service serves that
  begins `mint+<operation>://` (an operation is lower case: `[a-z0-9_-]+`) is a computed parameter of
  an operation it serves, never a literal; a client treats it so.

Parameters are typed so a secret round-trips into DuckDB without loss: `{"type": "<DuckDB logical
type>", "value": <JSON>}`; a bare string is shorthand for `VARCHAR`. Nested values (`MAP`, `STRUCT`,
`LIST`) are JSON objects and arrays. Version 1 covers key-value secrets — every mainstream type
(`s3`, `gcs`, `r2`, `azure`, `http`, `postgres`, `mysql`, `mssql`, …).

### Dynamic secrets

`"dynamic": true` means the service generates `params` on every `GET` and returns an `expires_at`.
A client caches the material until shortly before that time.

**Any secret type, any parameter.** A service MAY generate a parameter on each read: its whole
value, or a part of a string, including strings inside `MAP`, `STRUCT` and `LIST` values. A secret
with a generated parameter is `dynamic`, and its material carries an `expires_at`.
- **The provider is the consumer's.** The descriptor's `provider` MUST be one the DuckDB extension
  that uses the secret knows (`config`, `access_token`, …), never a name for the service's
  mechanism.
- **The client receives resolved values only.** How a service stores a generated parameter is its
  own: the syntax is **not part of the protocol**, like a variable's [references](#variables). (The
  reference server and tresor-server share one, `mint+<kind>://…`: see
  [the reference server](./reference-server.md#generated-parameters).) Material is a resolved copy:
  written back with `PUT`, it would store the generated values, not what generates them.
- **Redaction.** A service MUST list in `redact_keys` every parameter it generated, or whose value
  holds a generated part (the top-level key of a nested value).
- **`expires_at`** is the earliest expiry of what was generated, and is never `null` on a dynamic
  secret's material.

A dynamic secret's material may depend on **the caller**, for example a token minted for them for a
downstream server, or a claim of their token:
- It is made for the **effective user**: the direct caller, or under a delegation grant the
  **grant's user** (see [Delegation](#delegation)), never the server's own identity.
- A client MUST NOT serve material fetched for one caller to another: not across users, and not
  between a server's own work and a user's session.
- A service that cannot produce it answers `403 mint_refused` for a lasting refusal (the user's
  session at the identity provider has ended; the IdP refused; the caller's token has no such
  claim), and `503 service_unavailable` for an outage. It MUST NOT serve an empty value in place of
  one it could not make. A client MUST fail the lookup that needs it with the service's detail, and
  MUST NOT go on without it.

### Computed parameters

Some values need an **input** from the caller, not only their identity: SQL Server's backup key is
an RSA private key, and what a reader needs is not the key but the unwrap of one blob the backup
carries. Such a parameter holds, instead of its value, the service's reference to the operation
that computes it, `mint+<operation>://…` - a backup key's `private_key = 'mint+unwrap://…'` - and
the key never leaves the service. A client keeps the reference as the parameter's value: a secret
read back and written again keeps it.

`POST /v1/secrets/{name}/mint`:

```json
{"param": "private_key", "operation": "unwrap", "input": "<base64>", "context": {"thumbprint": "9A1F…"}}
```

answers `200 {"value": "<base64>"}`, optionally with `"cache_ttl": <seconds>`.

- **Bytes.** `input` and `value` are base64, standard alphabet, padded. Each decodes to at most 64 KiB;
  a service caps an operation's input lower (`unwrap`: 512 bytes; `sign`: by its algorithm).
- **`context`** (optional) — an object of strings, keys of the operation's own (`unwrap`:
  `thumbprint`, `padding`; `sign`: `key`). It is not secret: a service audits it. A service MAY
  ignore a key it does not know.
- **Permission.** Requires `use`, as a material read. Under a delegation grant: the grant's user's
  own, the result made for that user ([Delegation](#delegation)). A secret the caller
  cannot see is `404`, as every read; an `operation` the param does not name (an operation is lower
  case; another spelling is another operation), and a `param` whose value in the secret is not the reference
  `mint+<operation>://…` to the request's `operation` is `404 not_found` too (a client never sends
  one: it reads the material, and sends the operation the value names).
- **One failure for the computation.** An input or context the operation cannot compute is
  `422 invalid_input` with one fixed detail, whatever the cause (for `unwrap`: malformed base64, a
  wrong size, an unknown thumbprint, a wrong key, bad padding (either), a result that is not a
  PLAINTEXTKEYBLOB). The status and the detail MUST NOT tell the causes apart nor say at which step
  it failed, and a computed byte is never echoed. A service SHOULD NOT let the time of the answer
  tell them apart either (a key management service's own latency is outside its control). A body
  that is not such an object (no `param` or `operation`, an `input` that is not a string) is `422 invalid_input`
  too.
- **Not cached, unless the service says so.** A client computes each use with a request, so a
  revoked grant fails the next mint. `cache_ttl` (seconds) lets a client reuse the value for the
  same caller, secret version, param, input and context for at most that long; absent or `0`, it
  keeps nothing. A client never serves it to another caller.
- **Other answers**: `401 unauthenticated` (refresh and retry once); `403 no_verb`;
  `403 actor_not_allowed` (under delegation); `403 mint_refused`, a lasting refusal (what computes
  it refuses the service: a key management service's own permission); `429 rate_limited` with
  `Retry-After`, the caller made too many (this route only); `503 service_unavailable`, what
  computes it is unreachable now; `500 service_error`, it will not work until an operator acts.
- **Audit** (the service's): the secret, the caller (under delegation both identities), the param,
  the operation, the input's SHA-256, the context and the outcome (`ok`, `invalid_input`,
  `rate_limited`, `denied`, `refused`, `not_found`, `error`). Never the input's content or the value.
- **Writes.** What the reference names, and how a service stores what computes it, is the
  service's own, not part of the protocol (except `mint+sign://generate`,
  [Signing keys](#signing-keys)), like a generated parameter's. A service stores what it is
  given and refuses nothing by value, beyond its own syntax and what an operation requires of the
  secret it reads (`sign`'s `algorithm`, `public_keys`, `signature_context`): a reference it cannot
  parse, an operation it does not serve, or a literal that would be served as a reference (`422
  invalid_secret`, naming the parameter). A secret holding references (`ref+…`, `mint+…`) is written
  only by an administrator, as every secret is, and a service MAY keep it from a scoped one
  ([Permissions](#permissions)): what such a reference reaches is bounded by what the service itself may
  read, so a service's administrators are trusted with that, and its sources are kept narrow.

#### `unwrap`

The first operation: it unwraps SQL Server's backup and TDE keys. It is defined by the params of the
secret it reads, whatever the secret's type:

- **The keys**: the certificates the secret lists, `certificates` (`VARCHAR[]`, base64 DER) or
  `certificate`, whose thumbprints are the SHA-1 of the DER (hex, compared case-insensitively). They
  are the only keys the operation unwraps with: a key whose public key is not one of theirs is never
  used. For a key a key management service holds non-exportable (SQL Server's EKM `ASYMMETRIC KEY`
  in Azure Key Vault), the secret lists the keys' thumbprints as SQL Server shows them
  (`thumbprints`, from `sys.asymmetric_keys`) instead of certificates, and the service decrypts in
  the KMS with the padding its provider uses (Key Vault's EKM: RSA-OAEP with SHA-1). One secret
  serves every key it lists, so a rotation adds one to the secret.
- **Input**: the wrapped key as SQL Server stores it in the backup - CryptoAPI's little-endian byte
  order, the modulus's size (128-512 bytes, keys of 1024-4096 bits). The service reverses the bytes
  before it decrypts; an input of another size than the chosen key's modulus is `invalid_input`.
- **Context**: `thumbprint` - the certificate the backup's header names; a client SHOULD send it.
  Without one the service tries each of the secret's keys (the value's check tells the right one) or,
  when the secret lists more than one certificate, MAY answer `invalid_input`. `padding`
  (`oaep-sha256` | `pkcs1v15`), optional, restricts the decryption to one padding; a value that does
  not match the input, or an unknown one, is `invalid_input`.
- **Decryption**: RSA-OAEP with SHA-256 for both the hash and MGF1, no label (SQL Server 2025); then,
  where OAEP fails, a service MAY decrypt **PKCS#1 v1.5** (SQL Server 2017-2022) - only:
  - where the service performs the RSA operation itself, with a private key it reads - never through
    a key management service that tells a padding failure apart (by its answer or its time);
  - with **implicit rejection**: a padding failure yields a pseudorandom value that fails the
    value's check like any wrong blob (for 44 bytes, Go's `rsa.DecryptPKCS1v15SessionKey` with a
    fresh random decoy; OpenSSL 3.2+'s implicit rejection);
  - at a **uniform cost**: every `invalid_input` to a well-formed request costs both paddings for every key the
    service tries, so neither the answer nor its time tells at which step or with which key it
    failed.

  A service that does not decrypt v1.5 answers such an input `invalid_input`, as any.
- **Value**: the decrypted PLAINTEXTKEYBLOB as decrypted: a 12-byte header - `bType` 0x08,
  `bVersion` 0x02, a reserved u16, `aiKeyAlg` u32 (0x660E AES-128, 0x660F AES-192, 0x6610
  AES-256, 0x6603 3DES), `dwKeySize` u32, every integer little-endian - then the key (16, 24, 32 or
  24 bytes), which SQL Server pads with zeros to 44 bytes. A service checks the header, the
  algorithm, that the size matches and that the bytes it covers are present, and answers
  `invalid_input` otherwise.
- **Audit** adds the key's size and the padding that decrypted it.

Where the private keys live is the service's own, as for every operation. The reference server
and tresor-server share one form, which the conformance suite seeds: a secret of the service's own
type **`tresor_unwrap_key`** holding `keys` (one text of one or more PEM blocks, or a list; PEM or base64 PKCS#8 / PKCS#1),
redacted, referenced as `mint+unwrap://key/<name>`. A write that references a key secret is refused
unless the writer holds `update` on it (`422 invalid_secret`). A certificate that matches none of its keys
is not refused at write: such an unwrap is `invalid_input`, as any.

#### `sign`

It signs with a private key the service holds, which never leaves it, whatever the caller signs - a
release, a document, a token - for any verifier of the key's public half (tresor specs/060). A param
of any name holds the reference `mint+sign://…`; the secret's params below define the signature for
every such param of it, whatever its type, and the caller chooses only the key among those it lists:

- **`algorithm`** (required) - the signature algorithm, a plain param served to a `use` holder, one
  of the names below: lower case, matched exactly, never parsed. The names are an open registry: a
  new algorithm is a new name, not a change of the request's shape.
- **`public_keys`** (`VARCHAR[]`) - the keys it signs with, each base64 DER SubjectPublicKeyInfo
  (for ML-DSA and SLH-DSA, the IETF LAMPS profiles: a `hash-` algorithm's key is its set's, with the
  pure set's identifier), served as a plain param: written by an administrator for keys made
  outside the service, or generated on each read for keys the service made ([Signing
  keys](#signing-keys)). The keys a `sign` may use are exactly those `public_keys` serves at that
  moment: a key whose public half is not one of them is never used. Each fits the algorithm: an RSA key of at
  least 2048 bits for `rsa-*`, the curve for `ecdsa-*`, an Ed25519 key for `ed25519`, the parameter
  set's key for `ml-dsa-*`, `slh-dsa-*` and their `hash-` forms. A key is named by its fingerprint,
  the SHA-256 of its DER in hex, compared case-insensitively, with or without a `sha256:` prefix.
  During a rotation the secret lists more than one.
- **`signature_context`** (optional; ML-DSA, SLH-DSA and their `hash-` forms only) - the context
  string FIPS 204 and 205 sign with: the param's UTF-8 bytes, at most 255 (a binary context cannot be
  expressed), absent meaning empty; a plain param, so a verifier can read it. The caller never
  chooses it: a domain is the secret's owner's.

A service refuses at write (`422 invalid_secret`) a secret whose `sign` it could not serve: an
algorithm it does not serve, no `algorithm`, no `public_keys` where it does not make the keys, a key
that does not parse or does not fit, a `signature_context` beside another algorithm or longer than
255 bytes.

The request:
- **Context**: `key` - the fingerprint of the key to sign with; without it, the secret's only key. It
  is required when the secret lists more than one, so that a caller moves to a new key only once
  every verifier trusts its public half, and a caller SHOULD always send it (a rotation adds a key).
  A missing `key` where it is required, or one the secret does not list, is `invalid_input`.
- **Input**: for a prehashed algorithm, the digest the caller computed with the algorithm's hash (the
  service does not hash it again; a digest of another size is `invalid_input`); for a pure
  algorithm, the message itself, of any length from 0 to 64 KiB.

| `algorithm` | Input | Value |
| --- | --- | --- |
| `rsa-pkcs1v15-sha256`, `-sha384`, `-sha512` | the digest: 32, 48, 64 bytes | RSASSA-PKCS1-v1_5 (RFC 8017), EMSA-PKCS1-v1_5 from its step 2: the digest DER-encoded in a `DigestInfo` with that hash's identifier; as long as the modulus |
| `rsa-pss-sha256`, `-sha384`, `-sha512` | the digest: 32, 48, 64 bytes | RSASSA-PSS (RFC 8017), MGF1 with the same hash, a salt as long as the hash; as long as the modulus |
| `ecdsa-p256-sha256`, `ecdsa-p384-sha384` | the digest: 32, 48 bytes | ECDSA (FIPS 186-5), ASN.1 DER `SEQUENCE {r, s}` |
| `ed25519` | the message | Ed25519 (RFC 8032, pure), 64 bytes |
| `ml-dsa-44`, `-65`, `-87` | the message | ML-DSA (FIPS 204): 2420, 3309, 4627 bytes |
| `slh-dsa-{sha2,shake}-{128,192,256}{s,f}` | the message | SLH-DSA (FIPS 205) of that parameter set: 7856 to 49856 bytes |
| `hash-ml-dsa-{44,65,87}-sha512` | the digest: 64 bytes | HashML-DSA (FIPS 204) with SHA-512, sized as the pure one |
| `hash-slh-dsa-sha2-128{s,f}-sha256`, `hash-slh-dsa-sha2-{192,256}{s,f}-sha512` | the digest: 32, 64 bytes | HashSLH-DSA (FIPS 205) with that pre-hash, sized as the pure one |
| `hash-slh-dsa-shake-128{s,f}-shake128`, `hash-slh-dsa-shake-{192,256}{s,f}-shake256` | the digest: 32, 64 bytes | HashSLH-DSA (FIPS 205) with that pre-hash, sized as the pure one |

(Braces list names: `slh-dsa-sha2-128s` is one. DuckDB's extension signature, for instance, is
`rsa-pkcs1v15-sha256` by an RSA 2048 key over the SHA-256 of the concatenated SHA-256 digests of the
file's 1 MiB chunks, before its trailing 256-byte signature.)

- **Fail closed**: before it answers, the service verifies the signature with the chosen key's public
  half, whatever the algorithm. A private key that is not its other half never yields a signature:
  the answer is `500 service_error`, an operator must act (not `invalid_input`: it fails for every
  input, so it tells nothing of one).
- **Permission**: `use` on such a secret signs whatever its holder sends, so its holder speaks for
  the key to every verifier that trusts it. An administrator SHOULD grant it only to the role that
  signs, a service's rule SHOULD NOT give it, and a key SHOULD sign for one purpose.
- **Cache**: a signature stays valid, so a service MAY answer `cache_ttl`.
- **Audit** adds the key's fingerprint and the algorithm.

Where the private keys live is the service's own, as for every operation: a key management
service's signing, or a key secret of the service's own type as for `unwrap`. The reference server
does not serve `sign`: a write that references it is refused there (`422 invalid_secret`), and the
conformance suite does not drive it.

#### Signing keys

A service that advertises `capabilities.keys` makes a `sign` secret's keys itself, so that a private
half never exists outside it - no person, installer or job holds one:

- **Asking for keys.** The writer gives `algorithm` (and, as it may, `signature_context`), the
  computed param's value **`mint+sign://generate`** (matched exactly; a service's own reference
  syntax never reads it as a key of that name), and no `public_keys`. Writing such a secret, the
  service makes one key of the algorithm where its configuration keeps keys - its own sealed store
  or a key management service; neither the writer nor the secret names it. It refuses the write
  (`422 invalid_secret`) when it cannot make a key of that algorithm, when `public_keys` is given
  beside `generate`, or when the secret holds another `mint+sign://` reference beside it; a service
  without `capabilities.keys` refuses `generate` alike. A write that does not store the secret
  (`412`, `403`, `422`) leaves no key: a key made for it is destroyed. A create that finds the secret
  (`If-None-Match: *`, `412`) so makes none, and a seed run again never makes a second key. A write
  that generates may also answer `503 service_unavailable` or `500 service_error`, its key store's.
- **`public_keys` is generated.** On each read the service serves the public halves of the keys it
  keeps for the secret, from where they live - a rotation made in the key management service itself
  included. The secret is [dynamic](#dynamic-secrets): `public_keys` is in `redact_keys`, as every
  generated param, and its material carries an `expires_at`. A service SHOULD cache the list briefly
  (a minute) and set `expires_at` to match; the cache covers only changes made in the key store
  itself, since rotate and retire take effect at once. A key store it cannot reach fails the read
  (`503 service_unavailable`), one that refuses it or holds no key for the secret `500
  service_error`, never an empty list. The computed param is served as stored,
  `mint+sign://generate`.
- **A replace keeps the keys.** A `PUT` over such a secret keeps its keys. It is refused (`422
  invalid_secret`) when it gives `public_keys`, another algorithm, or drops or changes the computed
  param - so its material written back is refused for its generated `public_keys`: a replace gives
  the secret without them. A replace never moves a secret between keys the service made and keys
  made outside; to stop signing, delete the secret. A replace over a secret that is not a signing
  one and gives `generate` makes a key, as a create does.
- **Deleting the secret destroys every one of its keys**, irreversibly: the service never signs with
  them again, and deletes them, also in a key store that keeps deleted keys for a while. A backup
  made before still holds them; restoring it restores them.
- **Never exported.** No route serves a private half. The service's own backup is the only copy of
  keys in its sealed store.
- **One at a time.** Rotate, retire, replace and delete of one secret are serialized: the last-key
  rule below holds however requests interleave.

Keys made outside the service - an administrator's `public_keys`, the private halves where the
service's configuration reads them - only sign: `POST` and `DELETE` on their `/keys` are `422
invalid_secret`, and `GET` lists their `public_keys` with `managed: false`, without `created_at`.
`/keys` on a secret without a `mint+sign://` param is `422 invalid_secret` too.

The keys are managed by administrators, never by `use` (each requires `update`, so an administrator,
who need hold no `use`, sees them here):

| Method | Path | Answers |
| --- | --- | --- |
| `GET` | `/v1/secrets/{name}/keys` | `200 {"managed": true, "keys": [{"key": "sha256:<hex>", "public_key": "<base64 DER>", "created_at": "<RFC 3339>"}]}` |
| `POST` | `/v1/secrets/{name}/keys` | rotate, no body: `201 {"key": …, "public_key": …, "created_at": …}`, a new key of the secret's algorithm, beside the others |
| `DELETE` | `/v1/secrets/{name}/keys/{key}` | retire: `204`; the key leaves `public_keys` and its private half is destroyed, as when the secret is deleted. The last key is not retired (`422 invalid_secret`): delete the secret instead |

- **`key`** answers are `sha256:` and lower-case hex; `public_key` is a SubjectPublicKeyInfo, as in
  `public_keys`. `{key}` takes the fingerprint in any form the mint's context `key` accepts (hex in
  any case, with or without `sha256:`), percent-encoded as any path segment. A key the secret does
  not keep, in any form, is `404 not_found`.
- **A rotation takes three steps**: `POST` a new key; let every verifier trust its public half, then
  sign with it, naming it in the mint's context `key`; `DELETE` the old one. A retire stops new
  signatures only: a client may reuse one it cached (`cache_ttl`) until that runs out.
- **Version and audit.** Rotating and retiring change the secret's `version` and `updated_at`; a
  rotation made in the key store itself changes no `version`, as any generated value. Each is audited
  as a write with the key's fingerprint; a write that generates audits the new key's, and a delete
  every key it destroys.
- **Other answers** are a write's: `401`, `403 no_verb`, `403 actor_not_allowed`, `404 not_found`,
  `503 service_unavailable`, `500 service_error`.

### Conditional writes

`PUT` carries the secret as `{type, provider, scope, params, redact_keys}` (and optionally
`comment`) and follows HTTP preconditions, which is exactly what DuckDB's statements need:

| SQL | Request | On `412 Precondition Failed` |
| --- | --- | --- |
| `CREATE PERSISTENT SECRET … IN corp` | `PUT` + `If-None-Match: *` | error: already exists |
| `CREATE PERSISTENT SECRET IF NOT EXISTS …` | `PUT` + `If-None-Match: *` | silently nothing |
| `CREATE OR REPLACE PERSISTENT SECRET …` | `PUT` (no precondition): replaces a secret the caller holds `update` on, or creates one under its `create` | — |
| a replace that must not lose a concurrent change | `PUT` + `If-Match: "<version>"` (the `ETag` of the read) | error: changed meanwhile |
| `DROP PERSISTENT SECRET … FROM corp` | `DELETE`; `IF EXISTS` ignores `404` | — |

- **Answers.** `PUT` answers `201` when it created and `200` when it replaced, with the descriptor
  and its `ETag` (the quoted `version`). `DELETE` answers `204`. `PATCH` answers `200` with the
  descriptor. `If-None-Match` with an ETag (not `*`) fails only on that version.
- **A name the caller cannot see.** A `PUT` to a name that exists but is invisible to the caller is
  `403 no_verb`, not `412`. A caller allowed to create therefore learns that the name is taken, but
  nothing else about the secret. Every read of an invisible secret is `404`, like a missing one.

## Permissions

**Administrators** manage secrets; everyone else only uses what their roles are granted. Which
principals are administrators is the service's configuration.

**An administrator may be one of some secret types only** (a scoped administrator):
- It holds `create`, `update`, `delete` and `annotate` on secrets of those types only.
- It holds no `grant`. `use` of its secrets comes from an administrator's grants or from the service's rules
  ([Grants](#grants)).
- It creates no variables (they have no type).
- A replace stays within its types. A `PUT` over a secret of another type, or one that would change a secret's type
  out of them, is `403 no_verb`.
- A service MAY limit what a scoped administrator writes, such as a reference (`ref+…`) or a computed parameter
  (`mint+…`), and MAY keep its own types out of a scoped administrator's reach. The limit is checked before the
  value's syntax: such a write is `403 no_verb`, whatever the reference.
- A secret holding such material is then not the scoped administrator's to manage either. `update`, `delete` and
  `annotate` on it are `403 no_verb`, though its descriptor may list them ([Descriptor](#descriptor)).

| Verb | Level | Held by |
| --- | --- | --- |
| `create` | service | administrators, for secrets and variables; a scoped administrator, for secrets of its types (in `whoami`: `permissions.create`, [above](#identity)) |
| `use` | secret | the principals a grant names: roles and groups; and those a service's rule names ([Grants](#grants)) |
| `update` | secret | administrators: replace params / material, rotate and retire [signing keys](#signing-keys) |
| `delete` | secret | administrators |
| `annotate` | secret | administrators: set the comment |
| `grant` | secret | administrators, never a scoped one: give and take `use` |

- **`use` comes from a grant, or from a service's rule.** A grant gives `use` to a `role:` or a `group:`
  principal. A rule ([Grants](#grants)) gives it on more than one secret. An administrative role does not imply
  `use`: an administrator uses a secret only when one of their roles is granted it, as anyone else. Creating a
  secret does not imply it either.
- **Users do not create or share secrets.** A user keeps their own credentials in their own client
  (tresor: DuckDB's `CREATE SECRET`). So only an administrator can put a secret where others'
  lookups find it, or let anyone use it: a user cannot plant a secret on another's paths.
- Every other caller gets `403 no_verb` for the management verbs.

### Grants

| Method | Path | Meaning |
| --- | --- | --- |
| `GET` | `/v1/secrets/{name}/grants` | `[{id, principal, verbs[]}]` — requires `grant` |
| `PUT` | `/v1/secrets/{name}/grants/{id}` | create or replace a grant `{principal, verbs: ["use"]}` → `200` with the secret's grants |
| `DELETE` | `/v1/secrets/{name}/grants/{id}` | revoke → `204`, or `404` |

Writes are immediate: a client has no transaction to join them to, and tresor documents that a
`ROLLBACK` does not undo them.

A grant names a `role:` or a `group:` principal and the verbs `["use"]`, nothing else. Any other
principal or verb is `422 invalid_secret`. The id is the client's choice.

**A service's rules.** A service MAY give `use` beyond a secret's grants, by rules of its own (tresor-server: `use`
on a secret type, set by its administrators).
- A rule names `role:` or `group:` principals.
- It holds for every secret it covers, existing ones included, and is checked on every read.
- The `use` it gives shows in a descriptor's `permissions`, never among the secret's grants. It is managed where the
  service keeps its rules.

## Variables

Optional (`capabilities.variables`). A **variable** is a named string the service holds for its
callers: a bucket, an endpoint, a dataset's path, a setting shared by a team. It is not a DuckDB
secret: it takes no part in a secret lookup, and a client reads it only by name.

- A service without variables is a complete `duckdb-secrets/1` service. A client looks at the
  capability, never at a route: where it is `false` or absent, the routes below do not exist, and a
  client does not call them.
- Variables follow the rules of secrets: [names](#conventions), [permissions](#permissions),
  conditional writes, [errors](#errors) and [delegation](#delegation). Only what differs is below.

| Method | Path | Meaning |
| --- | --- | --- |
| `GET` | `/v1/variables` | the variables the caller may see, **without values** |
| `GET` | `/v1/variables/{name}` | one variable **with its value**, which requires `use` |
| `PUT` | `/v1/variables/{name}` | create or replace `{value, comment?}`, as [Conditional writes](#conditional-writes) |
| `DELETE` | `/v1/variables/{name}` | delete, which requires `delete` |
| `PATCH` | `/v1/variables/{name}` | `{"comment": "…"}`, which requires `annotate` |
| `GET` / `PUT` / `DELETE` | `/v1/variables/{name}/grants[/{id}]` | the variable's grants, as [Grants](#grants) |

```json
{
  "name": "lake_bucket",
  "comment": "The sales team's lake",
  "owner": "subject:https://idp.example/realms/corp|8f1c2d3e-…",
  "created_at": "2026-10-01T10:00:00Z",
  "updated_at": "2026-10-01T10:00:00Z",
  "version": "3",
  "sensitive": false,
  "permissions": ["use"]
}
```

`GET /v1/variables/{name}` adds `"value": "<string>"`, and MAY add `"expires_at"` (below).

- **The value is a UTF-8 string.** A service MAY refuse a longer value than it keeps (`422
  invalid_secret`); 64 KiB is always accepted.
- **References.** A service MAY let a value name where its content lives: a vault, a key store. Its
  syntax is the service's own (tresor-server: `ref+vault://…`, `ref+azkv://…`, `ref+aws://…`, `ref+gcp://…`,
  `ref+k8s://…` - [references](https://hugr-lab.github.io/tresor-server/references/)). The service resolves it when the value
  is read, and the client receives the resolved string. A service that does not resolve references
  stores a value as it was written. Only an administrator writes a reference, and only to a store
  the service allows. A reference that does not resolve fails the read: `503 service_unavailable`
  when it may resolve later, `500 service_error` when it will not.
- **`sensitive`.** It is `true` when the value is, or holds, material the service keeps as a secret
  (a resolved reference does). A client handles a sensitive value as secret material:
  - it never writes one to a log, an audit or an error;
  - it caches it no longer than a secret's material;
  - it never serves one fetched for one caller to another.
- **`expires_at`** (optional, RFC 3339, in the `GET` of one variable): until when the value may be used.
  A service sets it on a value it generates on each read - a token minted for the caller, say, with
  its own syntax as for [dynamic secrets](#dynamic-secrets) - or one that otherwise expires, and MUST
  mark such a value `sensitive`. Absent or `null`, the value has no expiry.
  - A client caches the value no longer than its `expires_at` (in practice until shortly before it),
    besides its other rules (a value marked not `sensitive` keeps the shorter of the two); not at all
    when it cannot read the field. A value already expired is served for this read and not kept.
  - Optional both ways: a client that does not know the field ignores it, and a service that does not
    send it is complete.
- **`use` comes only from a grant or a service's rule**, as for a secret. Under a delegation grant, a
  server reads with the user's own, and passes management on for administrators only.

## Delegation

Optional (`capabilities.delegation`). A **server** that serves users (a duckdb-acl node, a data
platform) acts for them through a **delegation grant**. A grant proves "this request is for user X's
session". The server adds none of its own rights to the user's:
- **`use` is the user's own.** The user gets exactly what an administrator granted them (their
  grants, and the service's rules that name their principals), as with their own login, for the
  statements the server runs for them. Nothing granted to the server passes to its users, and the
  service passes `use` only through a server it lets act for users ([Actors](#actors)).
- **Management passes through a server only for an administrator.** The user must hold an
  administrative role themselves, and the service's policy must let this server pass that verb on. A
  scoped administrator's management passes on the same way, within its types. This is how an
  administrator manages secrets through a node.
- Material that depends on the caller ([dynamic secrets](#dynamic-secrets): a token minted for
  them, a claim of their token) is made for the grant's **user**, never for the server.

A grant lets its server use, until it ends, what its user may use: a service lets act only servers it trusts with
that, and caps a grant's `ttl` (a server revokes the grant when the session ends, below). The user's principals are
those of the exchange: a role taken away, or an account disabled, at the identity provider still counts through a
live grant until it ends. Offboarding a user therefore also revokes their grants (central revocation,
`DELETE /v1/delegations?subject=…`).

Non-normative: a server MAY also serve a user's statement with its own identity, and no grant, where its own policy
is the gate. The service then sees the server: its grants apply, and material that depends on the caller is made for
the server. tresor on a duckdb-acl node uses a grant only for management and for the calls acl marks the user's
context (the user's own secrets there), and reads everything else as the node. The statement's trace
([Tracing](#tracing)) still joins the service's log to the server's audit.

### Actors

A service decides which servers may act for users at all (`client:` principals), whether each may
pass on `use` (the user's own), and which management verbs each may pass on for administrators. A
server that may not act, or not for the verb at hand, is `403 actor_not_allowed`; a verb the server
may pass on that the user does not hold is `403 no_verb`, as without a grant.

### Acting for a user

A server obtains a **delegation grant** when a user's session opens on it:

`POST /v1/delegations` — authenticated as the server, with the user's access token for this service
in the body:

```json
{"subject_token": "<user's access token>", "ttl": 28800}
```

→ `201 {"id": "…", "subject": "…", "actor": "client:acl-node-prod", "expires_at": "…"}`

- **The subject token** is a person's access token for this service (not a service's, and never the
  actor's own), verified like any bearer token. The user's principals are taken at the exchange; a
  new exchange picks up changed roles. The user hands the token to the server for exactly this
  exchange. The server forwards it to its audience, the service, and must keep it no longer.
- **Getting the subject token** (non-normative). The token a user presented to the server was issued
  *for the server*: its audience is not this service. The server exchanges it at the identity
  provider that issued it — RFC 8693 token exchange, or Entra's On-Behalf-Of — for a token whose
  audience is this service, and sends only that one here. The tresor client does this for
  duckdb-acl's sessions (`ACT_FOR_SESSIONS`).
- **Lifetime.** A grant may outlive the user's token, because a session outlives an access token.
  The service caps `ttl`. A server asks for the session's remaining lifetime and revokes the grant
  when the session ends (non-normative).
- **Using it.** From then on the server calls with its own token **and** `Delegation: <id>`. The
  service applies the rules above and audits both identities. `whoami` answers the user, with
  `actor` set to the server's `client:` principal, and `permissions.create` is what the user may
  create *through this server*. `GET /v1/secrets` lists what the user may use, plus, for an
  administrator, what they may manage through it.
- **Binding.** A grant is bound to its actor. Presented with another caller's token it is refused
  with `401 unauthenticated`: a stolen grant alone is useless.
- **Revocation:**
  - `DELETE /v1/delegations/{id}`, by its actor or an admin, answers `204`. The id travels in the
    path, so neither a service nor a proxy in front of it should log the path.
  - `DELETE /v1/delegations?actor=client:…&subject=subject:…` is **central revocation**. An admin
    revokes every grant matching the filters (at least one filter is required). Any other caller
    revokes the grants made for themselves, which ends every session a server holds for them. It
    answers `{"revoked": n}`.
  - A grant is a bearer credential: never logged.

## Tracing

A client may send the W3C Trace Context header `traceparent` (version `00`) with any request. It
carries the trace of the work that made the call: on a duckdb-acl node, the trace of the statement
behind it - a session's, or one the node works for as itself. tresor sends it only when that
statement has one and it is well-formed.

- A service **SHOULD** continue that trace: its own spans for the request, children of the
  `traceparent`, and its own telemetry (OpenTelemetry) under them. A service that does not trace
  ignores the header.
- A service **MUST NOT** trust the header for anything but correlation. It says nothing about who
  calls, and it is never a reason to allow or refuse.
- A malformed `traceparent` is ignored: never an error, never logged as it came.

A client may also send `X-Correlation-Id` with any request: the correlation id of the work that made
the call (on a duckdb-acl node, the statement's: its `TRACE '<id>'`, or the id its client sent). Its
value is 1 to 128 characters of `A-Z`, `a-z`, `0-9`, `.`, `_`, `:` and `-`. tresor sends it only when
the statement has one of that shape. A request may carry either header, both or neither.

A service of version 1 that does not know the header ignores it, but in a web page a header the
service's CORS does not allow fails the request at its preflight. A client in a page sends it only to
a service known to allow it; tresor in a page has no statement to trace and sends neither header.

- A service **MAY** keep it in its audit and its logs, next to the trace id.
- A service **MUST NOT** trust it for anything but correlation, as `traceparent`: it says nothing
  about who calls or what they may do.
- A value of another shape is ignored: never an error, never logged as it came.

No other trace header (`tracestate`, `baggage`) is defined.

## Errors

| `type` | Status | Meaning |
| --- | --- | --- |
| `unauthenticated` | 401 | token missing, invalid or expired — refresh and retry once |
| `no_verb` | 403 | the caller's roles do not hold the verb |
| `actor_not_allowed` | 403 | the server may not act for users for this verb |
| `mint_refused` | 403 | a value generated or computed for the caller could not be made (the detail says why) |
| `not_found` | 404 | no such secret, variable or signing key (or not visible) |
| `precondition_failed` | 412 | `If-None-Match` / `If-Match` not met |
| `invalid_secret` | 422 | the secret does not validate, or a key operation the secret does not allow ([Signing keys](#signing-keys)) |
| `invalid_input` | 422 | a [mint](#computed-parameters)'s input or context does not compute (one detail for every cause) |
| `rate_limited` | 429 | a [mint](#computed-parameters) only: the caller made too many; `Retry-After` says when to try again |
| `service_unavailable` | 503 | try later: the service or what it depends on is unreachable for now |
| `service_error` | 500 | the service cannot serve this, and trying again will not help until an operator acts: a value it holds that does not open (its key changed), a store in a state it refuses. The detail says what, never the value |

A client that does not know a `type` acts on the status: a `4xx` as a refusal of the request, a
`5xx` as the service's failure.

## Conformance

A service is `duckdb-secrets/1` when it passes the **conformance suite**: sqllogictests in tresor's
repository (`test/sql/conformance/`), driven against the service's URL through environment
variables. It checks what a client can observe:
- a service login and a person login, each followed by `whoami`;
- a secret the service holds, found by DuckDB's lookup, its material delivered;
- writes: create, conflict, replace, annotate, grant, revoke, drop;
- variables, only for a service that advertises them (`TRESOR_CONFORMANCE_VARIABLES`);
- generated parameters in the services' shared `mint+` syntax, only for a service that implements it
  (`TRESOR_CONFORMANCE_GENERATORS`);
- computed parameters, only for a service that serves them (`TRESOR_CONFORMANCE_MINT`): a secret
  with an operation, no parameters on its descriptor, an `unwrap` of known vectors (OAEP) with and
  without the thumbprint, an input that does not compute and an unknown thumbprint answered alike, a
  caller without `use`; PKCS#1 v1.5 vectors (SQL Server 2019, 2022) only for a service that decrypts
  them (`TRESOR_CONFORMANCE_MINT_V15`);
- a scoped administrator, only for a service that has them (`TRESOR_SCOPED_ADMIN_*`), an administrator of the type
  `http`:
  - `whoami`;
  - its type created and managed;
  - another type refused;
  - a replace kept within its types;
  - no grant and no variable;
  - the material limits a service MAY add, only where it does (`TRESOR_SCOPED_ADMIN_LIMITS`).

A run gives the suite's clients no `use` by a [rule](#grants): the suite checks who holds `use`.

This page is normative; the suite checks it and never requires what the page does not. It grows as
the page does (by additions). The [reference server](./reference-server.md) passes it in CI, next to
a real Keycloak.
