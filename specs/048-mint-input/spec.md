# Spec 048: a computed parameter - a value the secrets service computes from the caller's bytes (a backup key's unwrap)

- **Status**: draft
- **Date**: 2026-11-28
- **Author**: hugr lab
- **Asked by**: the owner (2026-11-28, through mssql-extension's spec 087 follow-up): an `mssql_backup_key`'s private
  key never leaves the secrets service; the unwrap of a backup's content key runs there

## Summary

A dynamic secret's generated parameter is resolved from the caller's identity alone (`mint+exchange://`,
`mint+claim://`). Some values need an **input** from the caller: SQL Server's backup key is an RSA private key, and
what a reader needs is not the key but the unwrap of one 128-512 byte blob the backup carries. This spec adds to
`duckdb-secrets/1`, by additions (the version stays):

- **an operation** - a parameter a secret declares, served only by `POST /v1/secrets/{name}/mint` with an input, never
  in the material;
- **public parameters** in descriptors - the non-secret ones a consumer chooses by (a certificate's thumbprint), with
  no material fetched;

and, for the consumer, a **storage-neutral** contract in duckdb-ext-common (`contracts/secret_compute.hpp`): a
secret's storage may compute a parameter from an input. A consumer works with DuckDB's secret manager as for any
secret and, for a parameter marked computed, asks the storage the secret came from - it never names tresor, and
DuckDB is not changed. tresor is the first storage that provides it: a mint for the statement's caller, cached in
memory only where the service allows (`cache_ttl`), and `corp.mint(...)` in SQL (a diagnostic, as
`tresor_secret_param`). tresor-server implements the service's side (its spec: the `mint+unwrap://` references to
a KMS, the crypto); mssql-extension the consumer (the owner, 2026-11-28: "mssql works only with the secret manager;
it knows nothing of tresor, and must not").

## Problem

mssql reads backups written `WITH ENCRYPTION` and backups of TDE databases (hugr-lab/mssql-extension#670). Its
`mssql_backup_key` secret holds the certificate, its private key and the key's password: stored in tresor today, the
material is fetched and the key and password reach every DuckDB that reads a backup. The key is the most valuable
thing the secret holds and the reader needs only one use of it per backup: unwrap the content key.

## Design

### Protocol (`website/docs/protocol.md`, additions to version 1)

- **Discovery**: `capabilities.mint` - `true` when the service serves operations (`POST …/mint`). Absent: `false`; a
  client never calls the route.
- **Material**: an optional `"operations": ["unwrap"]` - the parameters of this secret served only by a mint, never in
  `params`, never listed in `redact_keys` (they are not there). A key in both is invalid (a client refuses the
  material).
- **Descriptor**: an optional `"public": {"thumbprint": "…", "certificate": {"type": "BLOB", "value": "…"}}` -
  params typed as in material, that the service shows to whoever sees the descriptor. A service MUST NOT put there a
  key it lists in `redact_keys`, generates, or serves by an operation. Which params are public is the service's
  configuration (tresor-server: by the secret's type - `mssql_backup_key`'s `certificate` and `thumbprint`); the same
  values are in the material.
- **The mint**: `POST /v1/secrets/{name}/mint`, `{"param": "unwrap", "input": "<base64>"}` →
  `200 {"value": "<base64>"}`, optionally with `"cache_ttl": <seconds>`.
  - The input and the value are bytes (base64, standard alphabet, padded; anything else is `422 invalid_input`, the
    same answer). The input is at most 64 KiB; a service caps each operation lower (unwrap: 512 bytes), again with
    `422 invalid_input`.
  - Requires `use`, as a material read - under a delegation grant the server's own grants, the result made for the
    grant's user (protocol.md, Delegation). A secret the caller cannot see: `404`, as every read.
  - A param the secret does not declare in `operations`: `404 not_found`.
  - **One failure for the computation**: an input the operation cannot compute (for an unwrap: a wrong key, bad
    padding, a result that is not the expected format) is `422 invalid_input` with one fixed detail. The status and
    the detail MUST NOT tell the causes apart, nor say at which step it failed, and a computed byte is never echoed; a
    service SHOULD NOT let the time of the answer tell them apart either (a key management service's own latency is
    outside its control).
  - **Not cached, unless the service says so.** A client computes each use with a request: a revoked grant fails the
    next mint. `cache_ttl` (seconds, optional) lets a client reuse the value for the same caller, secret version, param
    and input for at most that long; absent or `0`, it keeps nothing. Never served to another caller.
  - `429 rate_limited` (with `Retry-After`): the caller made too many. Unknown to an older client: a 4xx refusal.
  - The value is secret material: a service never logs it nor the input's content; it audits the secret, the caller
    (under delegation both identities), the param, the input's SHA-256 and the outcome (`ok`, `invalid_input`,
    `rate_limited`, `denied`).
  - A service MAY refuse a write whose operation param it cannot serve by a mint (tresor-server: one that is not a
    `mint+` reference).
- **Errors**: `invalid_input` (422), `rate_limited` (429) are added to the table.
- **Conformance**: `TRESOR_CONFORMANCE_MINT=1` - a secret with an operation, its descriptor's public params, a mint
  with a known vector, an input that does not compute, a param not declared, a caller without `use`.
- How a service stores what computes an operation is its own, not part of the protocol (tresor-server: a
  `mint+unwrap://` reference - to a KMS key version, `azkv/…/<version>`, `aws/<arn>`, `gcp/…/cryptoKeyVersions/<n>`,
  `vault/<mount>/<key>?version=<n>`, the version required, with the sources and allow-list of its `ref+`; or to a key
  sealed in the service as a record of its own type that is never served, imported by tresor-server's own admin
  command, never through a DuckDB).

### The secret, as DuckDB holds it

- A material's operation is put into the DuckDB secret as a param of that name whose value is the VARCHAR
  `computed` (`secret_compute::MARKER`) - not redacted, holding nothing: it tells a consumer that the value is computed
  by the secret's storage, and under which param to ask. The rest of the material is as before (`certificate`,
  `thumbprint`, the scope).
- A listed entry (`duckdb_secrets()`, `SecretManager::AllSecrets`) carries its descriptor's public params, so a
  consumer chooses among candidates without fetching material. `corp.secrets()` gains `public`
  (`MAP(VARCHAR, VARCHAR)`, the values' text).
- `CREATE PERSISTENT SECRET … IN corp` sends params as DuckDB holds them, so an administrator writes
  `unwrap 'mint+unwrap://…'` beside the certificate - once the consumer's secret type accepts that param (mssql's
  side).

### The consumer API: `duckdb-ext-common/contracts/secret_compute.hpp` (storage-neutral)

DuckDB's secret manager finds a secret and hands out its params; it has no call with an input, and this spec does not
change DuckDB. The contract adds exactly that, beside the secret manager and in its terms - a storage, a secret, a
param - with nothing of tresor in it, so a consumer is the same whichever storage holds the secret. Charter R1-R5:
header-only, reached by name, stamped (magic `SCMP`, version 1), per DatabaseInstance in the ObjectCache. Owned by
duckdb-ext-common itself, not by a producer (any storage may provide it, any extension consume it): its spec 020
(hugr-lab/duckdb-ext-common#24) lays the header out.

```cpp
// the consumer (mssql): the secret as the secret manager gave it - a lookup's match, or GetSecretByName's entry
auto &entry = *match.secret_entry;
// its params read as the consumer reads its secret today (its own class, or a key-value secret)
if (unwrap_param == secret_compute::MARKER) {
	string why;
	auto compute = SecretCompute::Reach(db.GetObjectCache(), why); // null: another version of the contract
	ComputedValue out;                                             // wiped when it goes
	ComputeError error;
	if (!compute || !compute->Compute(context, entry.storage_mode, entry.secret->GetName(), "unwrap", blob, out, error)) {
		throw ...; // the consumer's own exception, from error.kind and error.message
	}
	// out.value: the bytes; out.reusable_until: unix seconds, 0 = for this statement only
}
```

```cpp
// a storage (tresor): provides for each storage it registers with the secret manager, by that storage's name
compute->Provide("corp", provider);   // shared_ptr<SecretComputeProvider>: virtual Compute(...)
```

- `Compute(ClientContext &, const string &storage, const string &secret, const string &param, const string &input,
  ComputedValue &out)` - `storage` is the secret entry's `storage_mode`, as the secret manager names it. The
  registry hands the call to the provider of that storage; a storage that provides none is refused
  (`NOT_COMPUTED`: "the secret storage %s computes no parameters").
- **No exception crosses the contract** (charter R1/R2: a type of one image is not the other's, an exception's
  included). `Compute` returns false with `ComputeError {kind, message}`, and the consumer throws its own: `DENIED`
  (the caller may not use the secret), `INVALID_INPUT` (the input does not compute - one message for every cause),
  `NOT_COMPUTED` (the param is not computed, the storage provides none, or does not serve now), `UNAVAILABLE` (what
  computes it cannot be reached now; may succeed later). A provider catches everything it raises. The message never
  holds the input or a computed byte.
- **From any thread, concurrently.** A consumer calls `Compute` during a scan's bind or init, on DuckDB's worker
  threads, with the statement's `ClientContext`, for several files at once (a striped backup: N files, N calls). The
  registry holds its lock only to find the provider, never across the provider's call; a provider takes no context
  lock and runs no query.
- `ComputedValue` holds the value in a buffer zeroed when it is destroyed or reassigned; the consumer copies what it
  needs into its own wiped memory, for the statement that asked, and keeps it beyond that statement no longer than
  `reusable_until` (0: not at all).
- A consumer fails closed: a marked param with no contract (`Reach` null) or no provider is an error, never a fall
  back to something else.

### tresor's provider

- **Several services at once.** One DuckDB may attach several tresor services (`corp`, `lab`, ...): each is a storage
  of its own in the secret manager, under its catalog's name, and tresor provides for each by that name - when it
  registers the storage (the first ATTACH of the name), for as long as the instance lives, as DuckDB keeps the storage
  itself (it cannot remove one). A call goes to the storage the secret came from and so to that storage's service,
  with that service's login and caller; nothing crosses between them (each storage's views, caches and audit are its
  own). A storage not serving now (DETACHed, logged off and not re-attached) refuses the call (`NOT_COMPUTED`, "%s is
  detached"); one re-attached to another service serves that service from then on, its cache emptied
  (`ResetCaches`).
- The same secret name in two services is two entries; the consumer passes the entry's `storage_mode`, and reads a
  secret by name with that storage (`GetSecretByName(name, storage)`: without one, DuckDB refuses a name two
  storages hold).
- `Compute` runs a mint for the statement's caller exactly as a lookup does (`CallerFor`: the node, or a duckdb-acl
  session through its grant). Its errors map to the contract's kinds: no `use` or a refused grant → `DENIED`;
  `invalid_input` → `INVALID_INPUT` (the service's one detail, with the secret and the param - never the input); a
  param not in `operations`, a storage DETACHed → `NOT_COMPUTED`; unreachable, `rate_limited`, `5xx` →
  `UNAVAILABLE`. A service without
  `capabilities.mint`: refused without a request.
- It holds no tresor lock across the HTTP call; the login's token renewal is shared under the session's own lock, as
  concurrent lookups share it today. N calls are N requests in parallel (the service's rate limit is per caller and
  secret, and allows a burst of a striped backup's size).
- `reusable_until` is the service's `cache_ttl` from now, 0 without one.
- **The cache**: only when the service answers a `cache_ttl` - none by default, so every statement's mint is a request
  and a revoked grant fails it. Per caller's view, as material (never shared between the node and an acl session, nor
  between sessions), keyed by (secret, version, param, SHA-256 of the input), for at most `cache_ttl`, bounded (256
  entries per view, the oldest out), every value wiped when it goes. It goes with the secret's material: a write
  (`Invalidate`), a list that no longer lists the secret or lists another version, `ResetCaches`, an acl session's
  end, a DETACH.
- Audited by tresor's own hook as kind `mint`: the secret, its type, `detail` the param and `sha256:<input's>`; a cache
  hit counted, not emitted. Never the input or the value.
- wasm too: nothing native is needed (DuckDB's HTTP client carries the POST); there the calls simply come one by one.

### `corp.mint(secret, param, input BLOB) -> BLOB`

The same call in SQL, for tests and diagnostics: needs `allow_unredacted_secrets` (as `tresor_secret_param`), since it
puts material into a result. A consumer never uses it (no nested query from a scan, no material in SQL).

### Pins

duckdb-ext-common: a new tag (v0.17.0) with `contracts/secret_compute.hpp` (and its spec there); no `oidc/` change,
so duckdb-acl need not move for hugr-node's header check. mssql-extension takes the same tag (the header alone: it is
header-only).

## Enforcement & security

- The key never leaves the service: the material holds no key, and a mint answers only the computed value for the
  caller's input. The value is the content key of one backup - what the reader needs and no more.
- `use` is checked on every mint: nothing is cached unless the service answers a `cache_ttl`, so a revoked grant fails
  the next statement's mint. With a `cache_ttl` the bound is that ttl, or the list's refresh when it no longer lists
  the secret.
- One computation error, no computed byte echoed: no padding oracle through the client either - tresor's error is the
  service's fixed detail, and the client's own message names the secret and the param, never the input.
- **Rotation** needs nothing of the protocol. A SQL Server certificate's key never changes: rotating it is a new
  certificate, which wraps new backups while the old ones still need the old key. So each certificate is a secret of
  its own (the same scope allowed), chosen by the backup's thumbprint, and an old one is dropped once no backup kept
  needs it (its mints, audited by thumbprint, show which are still read). On the service's side (tresor-server's spec)
  a key in a KMS - Azure Key Vault, AWS KMS, GCP KMS, OpenBao / Vault transit - is named by its version, never "the
  latest": a KMS's own rotation makes new key material no certificate holds.
- A version mismatch of the contract: `Reach` returns null with the reason; the consumer fails closed (no key, no
  read), it never falls back to fetching a private key.
- The registry routes by the storage the secret manager named for the secret: a provider answers only for storages it
  provided, and only the extension that registered a storage provides for it (tresor: its own `TresorSecretStorage`'s
  names; `Provide` refuses a name already provided). Another extension's provider cannot take a tresor secret's
  calls, nor tresor another storage's.
- A service without `capabilities.mint`: tresor refuses the call without a request ("does not serve mints"); a
  material that declares `operations` from such a service is refused.

## Testing

- `test/sql/attach/mint.test` against the fake service (an operation that computes a known function of the input -
  the client carries bytes and does no crypto): the material's `operations` and the `computed` param; public params
  in `duckdb_secrets()` and `corp.secrets()`; `corp.mint` with and without `allow_unredacted_secrets`; no `cache_ttl` -
  a request per mint, a revoked grant fails the next; a `cache_ttl` - one request per (input, version) within it, a new
  version or a write drops it; a caller without `use`; `invalid_input` (a bad base64 too), `rate_limited`, a param
  not declared, a service without the capability; acl sessions (the actor stub): one session's result never served
  to another.
- The contract from a test-only consumer extension that knows nothing of tresor (as `tresor_embedder`, built, never
  linked): a lookup through the secret manager, `Compute` on the marked param, a stamped mismatch, a storage with no
  provider; two attached services - a secret of each (the same name in both too) computed by its own service, a
  DETACHed one refused while the other serves.
- Conformance against the reference server (`server/`), which implements `mint+unwrap://` with an RSA key from its
  configuration (OAEP-SHA-256, the PLAINTEXTKEYBLOB check), on mssql's public test vectors (R8): 17, verified by
  mssql's unwrap - 5 from its committed samples (RSA 3072, AES-256: a backup's key and a TDE database's DEK) and 12
  synthetic (RSA 2048 / 3072 / 4096 x AES-128 / 192 / 256 / 3DES, each with its certificate, PEM key and PVK). Test-only
  material, copied into `test/data/mint/`; the blob as the backup stores it, before the reversal.
- Concurrency: the test consumer runs several mints at once from worker threads (a striped backup's shape).
- Also on DuckDB's HTTP client (`TRESOR_HTTP_CLIENT=duckdb`).

## Alternatives considered

- **`tresor_mint` as a global SQL function a consumer calls**: a consumer would run SQL from inside a scan (a nested
  query, the context's lock) or invoke a catalog function by hand, and the key would be a SQL value. The contract is
  the consumer's path; the SQL function is a diagnostic.
- **A tresor-named contract (`contracts/tresor_mint.hpp`)**: the consumer would know tresor. The owner's rule is that
  a consumer knows only the secret manager; the neutral contract is in its terms.
- **A method on DuckDB's `SecretStorage` (`ComputeSecretParameter`)**: the native place, but a change to DuckDB, which
  this spec does not make. The contract is shaped as that method would be (a storage, a secret, a param, an input),
  so it can move there later.
- **The input as a query parameter of `GET /v1/secrets/{name}`**: a GET with a body or a 512-byte query, cached by
  proxies, logged in paths.
- **A route per param (`/mint/{param}`)**: the param is data, and names are not path-safe by rule.
- **No public params - `GetSecretByName` for each candidate**: works (mssql's fallback), but fetches every candidate's
  material, and a dynamic one's mint, to read a thumbprint.

## Follow-ups

- Other operations on the same route: a signature (`sign` with a key the service holds), a decryption for a
  consumer's other formats.
