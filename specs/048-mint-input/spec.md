# Spec 048: a computed parameter - a value the secrets service computes from the caller's bytes (a backup key's unwrap)

- **Status**: implemented (2026-11-28; with duckdb-ext-common v0.17.0); under a delegation grant the mint's `use` is
  the user's own (amended by 059)
- **Date**: 2026-11-28
- **Author**: hugr lab
- **Asked by**: the owner (2026-11-28, through mssql-extension's spec 087 follow-up): an `mssql_backup_key`'s private
  key never leaves the secrets service; the unwrap of a backup's content key runs there, with the key in a KMS; mssql
  works only with DuckDB's secret manager ("it knows nothing of tresor, and must not"); DuckDB is not changed
- **Spans**: duckdb-ext-common spec 020 (the contract, hugr-lab/duckdb-ext-common#24); tresor-server spec 039 (the
  service: references to a KMS, the crypto); mssql-extension spec 087 (the consumer)

## Summary

A dynamic secret's generated parameter is resolved from the caller's identity alone (`mint+exchange://`,
`mint+claim://`). Some values need an **input** from the caller: SQL Server's backup key is an RSA private key, and
what a reader needs is not the key but the unwrap of one 128-512 byte blob the backup carries. This spec adds to
`duckdb-secrets/1`, by additions (the version stays):

- **an operation** - a parameter a secret declares, served only by `POST /v1/secrets/{name}/mint` with an input (and
  an optional context), never in the material;
- **public parameters** in descriptors - the non-secret ones a consumer chooses by (a key's certificates'
  thumbprints), with no material fetched;
- **`unwrap`**, the first operation, defined exactly (SQL Server's wrapped key, RSA-OAEP-SHA-256, a PLAINTEXTKEYBLOB).

For the consumer, the value is reached through a **storage-neutral** contract in duckdb-ext-common
(`contracts/secret_compute.hpp`, its spec 020): a consumer works with DuckDB's secret manager as for any secret and,
for a parameter marked computed, asks the storage the secret came from - it never names tresor. tresor provides it for
each storage it registers: a mint for the statement's caller, cached in memory per caller only where the service
allows (`cache_ttl`), and `corp.mint(...)` in SQL (a diagnostic, as `tresor_secret_param`).

## Problem

mssql reads backups written `WITH ENCRYPTION` and backups of TDE databases (hugr-lab/mssql-extension#670). Its
`mssql_backup_key` secret holds the certificate, its private key and the key's password: stored in tresor today, the
material is fetched and the key and password reach every DuckDB that reads a backup. The key is the most valuable
thing the secret holds and the reader needs only one use of it per backup: unwrap the content key.

## Design

### Protocol (`website/docs/protocol.md`, additions to version 1)

- **Discovery**: `capabilities.mint` - `true` when the service serves operations. Absent: `false`; a client never
  calls the route, and refuses a material that declares `operations`.
- **Material**: an optional `"operations": ["unwrap"]` - the params of this secret served only by a mint: never in
  `params`, never in `redact_keys`. A key in both `operations` and `params` is invalid (a client refuses the
  material).
- **Descriptor**: an optional `"public"` - params typed as in material, shown with the descriptor so a consumer can
  choose among secrets without fetching material:

  ```json
  "public": {
    "thumbprints": {"type": "VARCHAR[]", "value": ["9A1F…", "3C07…"]},
    "certificates": {"type": "VARCHAR[]", "value": ["MIID…", "MIIE…"]}
  }
  ```

  - A service puts `public` only on a descriptor whose caller holds `use` (a consumer that chooses by it must be able
    to read and compute the secret it chose).
  - It MUST NOT put there a key it lists in `redact_keys`, generates, or serves by an operation. The same values are
    in the material.
  - Which params are public is the service's configuration (tresor-server: by the secret's type -
    `mssql_backup_key`'s `certificates` and `thumbprints`).
- **The mint**: `POST /v1/secrets/{name}/mint`, `{"param": "unwrap", "input": "<base64>", "context": {"thumbprint":
  "9A1F…"}}` → `200 {"value": "<base64>"}`, optionally with `"cache_ttl": <seconds>`.
  - `input` and `value` are bytes: base64, standard alphabet, padded. The input is at most 64 KiB; a service caps
    each operation lower (unwrap: 512 bytes).
  - `context` (optional): an object of strings, keys of the operation's own (unwrap: `thumbprint`). It is not secret:
    a service audits it. A service MAY ignore a key it does not know.
  - Requires `use`, as a material read: under a delegation grant the server's own grants, the result made for the
    grant's user. A secret the caller cannot see is `404`, as every read.
  - A param the secret does not declare in `operations`: `404 not_found` (a client never sends one: it knows the
    material's `operations`).
- **One failure for the computation**: an input or context the operation cannot compute (for unwrap: a malformed
  base64, a wrong size, an unknown thumbprint, a wrong key, bad padding, a result that is not a PLAINTEXTKEYBLOB) is
  `422 invalid_input` with one fixed detail. The status and the detail MUST NOT tell the causes apart, nor say at
  which step it failed, and a computed byte is never echoed. A service SHOULD NOT let the time of the answer tell them
  apart either (a key management service's own latency is outside its control).
- **Not cached, unless the service says so.** A client computes each use with a request, so a revoked grant fails the
  next mint. `cache_ttl` (seconds, optional) lets a client reuse the value for the same caller, secret version, param,
  input and context for at most that long; absent or `0`, it keeps nothing. It is never served to another caller.
- **Other answers** on this route:
  - `401 unauthenticated`: as on every route, refresh and retry once.
  - `403 no_verb`: no `use`.
  - `403 mint_refused`: a lasting refusal - what computes it refuses the service (a KMS's own permission). The
    Errors table's meaning widens to "a value generated or computed for the caller could not be made".
  - `403 actor_not_allowed`: under delegation, as on every route.
  - `429 rate_limited` with `Retry-After`: the caller made too many. Defined for this route only.
  - `503 service_unavailable`: what computes it is unreachable now.
  - `500 service_error`: it will not work until an operator acts.
- **The audit** (a service's): the secret, the caller (under delegation both identities), the param, the input's
  SHA-256, the context and the outcome (`ok`, `invalid_input`, `rate_limited`, `denied`, `refused`). Never the input's
  content or the value.
- **Writes**: an operation's param is written as the service stores what computes it (below). A service MUST refuse a
  write that stores `computed` (the marker a client shows, below) as an operation's param: a secret read back and
  written again.
- **Errors**: `invalid_input` (422) and `rate_limited` (429, the mint only) are added to the table.
- **Conformance**: `TRESOR_CONFORMANCE_MINT=1` - a secret with an operation; its descriptor's public params, absent
  without `use`; an unwrap of a known vector, with and without its thumbprint; an input that does not compute and an
  unknown thumbprint, the same answer; a caller without `use`.

### `unwrap` (the first operation)

For a secret whose type holds SQL Server's backup certificates (`mssql_backup_key`):

- **Input**: the wrapped key as SQL Server stores it in the backup - CryptoAPI's little-endian byte order, the
  modulus's size (128-512 bytes). The service reverses the bytes before it decrypts.
- **Decryption**: RSA-OAEP with SHA-256 for both the hash and MGF1, no label - by the private key of the certificate
  whose SHA-1 thumbprint (of its DER, hex, compared case-insensitively) is `context.thumbprint`. A client SHOULD send
  it (the backup's header names it); without one a service MAY try the secret's keys (OAEP's check tells the right
  one) or, when the secret lists more than one certificate, answer `invalid_input` - every bad input would otherwise
  cost a decryption per key. Never PKCS#1 v1.5.
- **Value**: the decrypted PLAINTEXTKEYBLOB as decrypted: a 12-byte header - `bType` 0x08, `bVersion` 0x02, a
  reserved u16, `aiKeyAlg` u32 (0x660E AES-128, 0x660F AES-192, 0x6610 AES-256, 0x6603 3DES), `dwKeySize` u32 -
  every integer little-endian - then
  the key (16, 24, 32 or 24 bytes); SQL Server pads it with zeros to 44 bytes. A service checks the header, the
  algorithm, that the size matches and that the bytes it covers are present, and answers `invalid_input` otherwise.
- **The certificates** a secret lists are the only keys it unwraps with: a key (a KMS key's version) whose public key
  is not one of their certificates' is never used.

How a service stores what computes it is its own, not part of the protocol (tresor-server: `unwrap
'mint+unwrap://…'`, a reference to a KMS key - `azkv/…`, `aws/<arn>`, `gcp/…`, `vault/<mount>/<key>` - with the
sources and allow-list of its `ref+`, its versions matched to the secret's certificates by their public keys; or to a
key sealed in the service as a record of its own type that is never served, imported by tresor-server's own admin
command, never through a DuckDB).

### The secret, as DuckDB holds it

- A material's operation is put into the DuckDB secret as a param of that name whose value is the VARCHAR `computed`
  (`secret_compute::MARKER`) - not redacted, holding nothing: it tells a consumer that the value is computed by the
  secret's storage, and under which param to ask. The rest of the material is as before (`certificates`,
  `thumbprints`, the scope).
- A listed entry (`duckdb_secrets()`, `SecretManager::AllSecrets`) carries its descriptor's public params, so a
  consumer chooses among candidates without fetching material. The client drops from `public` any key it always
  redacts (`AlwaysRedacted`: a misconfigured service cannot show a password to every lister), and all of `public` from
  a descriptor whose `permissions` lack `use` (an administrator's view of a secret it manages: never chosen by a
  consumer). `corp.secrets()` gains
  `public` (`MAP(VARCHAR, VARCHAR)`, the values' text).
- `CREATE PERSISTENT SECRET … IN corp` sends params as DuckDB holds them, so an administrator writes `unwrap
  'mint+unwrap://…'` beside the certificates (once the consumer's secret type accepts that param: mssql's side). A
  secret read back and written again would carry the marker; the service refuses it (above) - the client does not
  know at a write which params are an operation's.

### The consumer's side (duckdb-ext-common spec 020)

```cpp
// mssql: the secret as the secret manager gave it - a lookup's match, or GetSecretByName(name, storage)'s entry;
// its params read as mssql reads its own secret (its class, through its type's deserializer: tresor spec 032)
if (unwrap == secret_compute::MARKER) {
	string why;
	auto compute = secret_compute::SecretCompute::Reach(db.GetObjectCache(), why); // null: another version
	secret_compute::ComputeRequest request {entry.storage_mode, entry.secret->GetName().GetIdentifierName(), "unwrap",
	                                        wrapped, {{"thumbprint", thumbprint}}};
	secret_compute::ComputedValue out; // non-copyable, an inline buffer wiped when it goes
	secret_compute::ComputeError error;
	if (!compute || !compute->Compute(context, request, out, error)) {
		throw ...; // mssql's own exception, from error.kind and error.Message()
	}
	// out.Data(), out.Size(): for this statement only
}
```

- Routed by the storage the secret came from (`entry.storage_mode`), one provider per name; no exception crosses;
  kinds `DENIED`, `INVALID_INPUT`, `NOT_COMPUTED`, `UNAVAILABLE`,
  `FAILED`; callable concurrently from worker threads with the running statement's context. The layout is spec 020's.
- **Reuse by a consumer** is bounded by what it checks for each caller. Without a check, a value serves the
  statement that asked, no longer: reuse across statements is the storage's, which tells callers apart (tresor's
  cache, below). A consumer that checks, in every statement and in that statement's context, that the caller still
  sees the secret - `AllSecrets` through the statement's transaction, the secret listed with the public params it was
  chosen by - may reuse the value within the scope it checks (mssql, spec 087 D13: an opened backup, the owner's
  decision of 2026-11-28). A revocation then reaches it with the list's refresh (30 s), and not while the service
  is unreachable (the last list stays authoritative).
- A consumer fails closed: a marked param with no contract (`Reach` null) or no provider is an error, never a fall
  back to something else.

### tresor's provider

- **Provided with the storage.** tresor provides for a name once, just before it registers the storage with the
  secret manager (the first ATTACH of the name, `StorageFor`, before its tie-break retries), remembers the
  provisions it holds (its storage registry), and registers nothing - the ATTACH fails - when the registry refuses:
  a tresor storage exists under a name only with tresor's provision. A provision whose storage then fails to register
  stays tresor's, answering `NOT_COMPUTED`, and a later ATTACH of the name does not provide again. The one exception:
  when `Reach` fails (another version of the contract), tresor registers its storages for lookups and computes
  nothing - no provision of its exists. It never withdraws: DuckDB keeps the storage, so tresor keeps its provision.
- **Several services at once.** Each attached tresor service is a storage of its own (`corp`, `lab`, ...), provided
  for by its name. A call goes to the storage the secret came from and so to that storage's service, with that
  service's login and caller; nothing crosses between them (each storage's views, caches and audit are its own). A
  storage not serving now (DETACHed) answers `NOT_COMPUTED` ("%s is detached"); one re-attached to another service
  serves that service from then on, its cache emptied (`ResetCaches`).
- **The caller** is the running statement's, as for a lookup (`CallerFor`: the node, or a duckdb-acl session through
  its grant). `Compute` on a context with no query running is refused (`DENIED`): between statements the caller would
  be the node, whose grants are not the session's. On 2.0 that is `context.transaction.HasActiveTransaction() &&
  context.transaction.GetActiveQuery() != MAXIMUM_QUERY_ID` (set at a query's start, reset at its end; a transaction
  alone stays active between the statements of a `BEGIN`).
- **Before a request**: the storage serves a service with `capabilities.mint` (else `NOT_COMPUTED`, "does not serve
  computed params"); the secret is listed for the caller and its material declares the param in `operations` (the
  material read as for a lookup, cached as material is), else `NOT_COMPUTED`.
- **The answers**, mapped to the contract's kinds:

  | Service | Kind |
  | --- | --- |
  | `200` | (the value) |
  | `401` after the retry, a refused grant, `403 no_verb`, `403 actor_not_allowed` | `DENIED` |
  | `404` | the material read again: the param no longer an operation → `NOT_COMPUTED`; the secret gone → `DENIED` |
  | `422 invalid_input` | `INVALID_INPUT` (the service's one detail, with the secret and the param, never the input) |
  | `503`, `429 rate_limited`, unreachable | `UNAVAILABLE` |
  | `403 mint_refused`, `500`, any other answer, one that does not parse | `FAILED` |

- It holds no tresor lock across the HTTP call; the login's token renewal is shared under the session's own lock, as
  concurrent lookups share it today. N calls are N requests in parallel (the service's rate limit is per caller and
  secret, and allows a burst of a striped backup's size).
- **The cache**: only when the service answers a `cache_ttl` - none by default, so every statement's mint is a request
  and a revoked grant fails it. Per caller's view, as material (never shared between the node and an acl session, nor
  between sessions), keyed by (secret, version, param, SHA-256 of the input, the context), for at most `cache_ttl`,
  bounded (256 entries per view, the oldest out), every value wiped when it goes. It goes with the secret's material:
  a write (`Invalidate`), a list that no longer lists the secret or lists another version, `ResetCaches`, an acl
  session's end, a DETACH.
- Audited by tresor's own hook as kind `mint` (`tresor_audit.hpp`'s list of kinds gains it in its comment, no bump;
  acl-otel's mapping too): the secret, its type, `detail` the param and `sha256:<input's>`; a cache hit counted, not
  emitted. Never the input or the value.
- wasm too: nothing native is needed (DuckDB's HTTP client carries the POST); there the calls come one by one.

### `corp.mint(secret, param, input BLOB [, context MAP(VARCHAR, VARCHAR)]) -> BLOB`

The same call in SQL, for tests and diagnostics: needs `allow_unredacted_secrets` (as `tresor_secret_param`), since it
puts material into a result. A consumer never uses it (no nested query from a scan, no material in SQL).

### Pins

duckdb-ext-common: a new tag (v0.17.0) with `contracts/secret_compute.hpp` (spec 020); no `oidc/` change, so
duckdb-acl need not move for hugr-node's header check. mssql-extension takes the same tag.

## Enforcement & security

- The key never leaves the service: the material holds no key, and a mint answers only the computed value for the
  caller's input. The value is the content key of one backup - what the reader needs and no more.
- `use` is checked on every mint: nothing is cached unless the service answers a `cache_ttl`, and a consumer never
  keeps a value beyond its statement, so a revoked grant fails the next statement's mint. With a `cache_ttl` the bound
  is that ttl, or the list's refresh when it no longer lists the secret.
- One computation error, no computed byte echoed: no padding oracle through the client either - tresor's error is the
  service's fixed detail, and its own message names the secret and the param, never the input.
- **Rotation** needs nothing of the protocol. A SQL Server certificate's key never changes; rotating is a new
  certificate, which wraps new backups while the old ones still need the old key. In the KMS that is a new version of
  the same key (Azure Key Vault, GCP KMS, OpenBao / Vault transit; AWS KMS: a new key, its asymmetric material never
  rotates), and in the secret one more certificate in `certificates` / `thumbprints`. One secret serves every
  certificate it lists, chosen by the backup's thumbprint; the service matches a key version to a certificate by its
  public key, and uses no version that matches none - a KMS's own rotation, making material no certificate holds,
  unwraps nothing. An old certificate is dropped from the secret once no backup kept needs it (mints, audited with
  their thumbprint, show which are still read).
- One provider per storage name, and a tresor storage only with tresor's provision (spec 020): another extension
  cannot take a tresor storage's calls, nor tresor another's - against mistakes; an extension is native code in the
  process, trusted as such.
- A version mismatch of the contract: `Reach` returns null with the reason; the consumer fails closed (no key, no
  read), it never falls back to fetching a private key.

## Testing

- `test/sql/attach/mint.test` against the fake service (an operation that computes a known function of the input -
  the client carries bytes and does no crypto): the material's `operations` and the `computed` param; public params in
  `duckdb_secrets()` and `corp.secrets()`, an always-redacted key dropped from them, none without `use`;
  `corp.mint` with and without `allow_unredacted_secrets`, with a context; no `cache_ttl` - a request per mint, a
  revoked grant fails the next; a `cache_ttl` - one request per (input, context, version) within it, a new version or
  a write drops it; each answer of the table above; a service without the capability; acl sessions (the actor stub):
  one session's result never served to another.
- The contract from a test-only consumer extension that knows nothing of tresor (as `tresor_embedder`: built, never
  linked, so the call crosses two images): a lookup through the secret manager, `Compute` on the marked param, a
  stamped mismatch, a storage with no provider, a call with no query running; two attached services - a secret of each
  (the same name in both too) computed by its own service, a DETACHed one refused while the other serves; several
  calls at once from worker threads (a striped backup's shape).
- Conformance against the reference server (`server/`), which implements `unwrap` with RSA keys from its
  configuration, on mssql's public test vectors (its requirement R8): 17, verified by mssql's unwrap - 5 from its
  committed samples (RSA 3072, AES-256: a backup's key and a TDE database's DEK) and 12 synthetic (RSA 2048 / 3072 /
  4096 x AES-128 / 192 / 256 / 3DES, each with its certificate, PEM key and PVK). Test-only material, copied into
  `test/data/mint/`; the blob as the backup stores it, before the reversal. A secret of two certificates: either
  backup unwrapped, with its thumbprint and without.
- Also on DuckDB's HTTP client (`TRESOR_HTTP_CLIENT=duckdb`).

## As implemented

- **Client** (`src/tresor_mint.cpp`, `tresor_storage.cpp`): a secret not listed for the caller is `NOT_COMPUTED`, one
  listed without `use` `DENIED`; a 401 after the retry (the renewed login refused) `DENIED`; `502`/`504` beside
  `503` `UNAVAILABLE`; a value that is not base64, empty or over 512 bytes `FAILED`; an input over 64 KiB
  `INVALID_INPUT` without a request. Listed entries that carry public params go through their type's deserializer
  (specs/032), so a consumer reads them as its own class; those without stay key-value secrets.
- **The registry's** `Compute` treats a provider's success with an empty value as `FAILED` (spec 020's review).
- **Tests**: `test/sql/attach/mint.test`, `mint_consumer.test`, `mint_mismatch.test`, `mint_sessions.test` (the fake's
  `mint`, `mint2`, `nomint`, `actmint` realms); `test/extension/compute_consumer`; `test/sql/conformance/mint.test`
  against the reference server (`TRESOR_CONFORMANCE_MINT*`, `scripts/ci/test_keycloak.sh`).
- **Reference server** (`server/internal/api/unwrap.go`): `unwrap_keys` in its configuration (PEM files by name,
  several keys under one name for a rotated certificate) and `mint+unwrap://key/<name>`; `public_params` by type
  (`mssql_backup_key`'s `certificates`, `thumbprints` and their singulars built in). Without a thumbprint it tries
  each of the secret's keys; every failure costs the same decryptions (a decoy). A write storing `computed` as
  `unwrap`, as any param of an `mssql_backup_key`, or as a param the stored secret serves by an operation is `422`
  (on a create there is no stored operation to compare with). No `cache_ttl`, no rate limit.

## Alternatives considered

- **`unwrap_bytes` / `tresor_mint` as a SQL function a consumer calls**: a consumer would run SQL from inside a scan
  (a nested query, the context's lock; a new connection loses the acl session's caller) or invoke a catalog function
  by hand, and the key would be a SQL value in memory no one wipes. The contract is the consumer's path; the SQL
  function is a diagnostic.
- **A tresor-named contract (`contracts/tresor_mint.hpp`)**: the consumer would know tresor. The owner's rule is that a
  consumer knows only the secret manager; the neutral contract is in its terms.
- **A method on DuckDB's `SecretStorage` (`ComputeSecretParameter`)**: the native place, but a change to DuckDB, which
  this spec does not make. The contract is shaped as that method would be, so it can move there later.
- **A secret per certificate, KMS references pinned to a version**: works, but every rotation is a new secret; one
  secret per key, its versions matched to certificates by the service, is what the owner chose (2026-11-28).
- **A consumer's own cache by `reusable_until`**: a consumer cannot tell callers apart (the node, acl sessions), so a
  value kept across statements without a per-caller check could reach another caller. The storage caches; a
  consumer reuses only within a scope it checks per caller (above).
- **The input as a query parameter of `GET /v1/secrets/{name}`**: a 512-byte query, cached by proxies, logged in paths.
- **A route per param (`/mint/{param}`)**: the param is data, and names are not path-safe by rule.
- **No public params - `GetSecretByName` for each candidate**: works (mssql's fallback), but fetches every candidate's
  material to read a thumbprint.

## Follow-ups

- Other operations on the same route: a signature (`sign` with a key the service holds), a decryption for a
  consumer's other formats.
