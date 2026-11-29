# Spec 050: `unwrap` for every SQL Server backup - PKCS#1 v1.5, RSA 1024, EKM keys; a service that knows no types

- **Status**: implemented (2026-11-29, with duckdb-ext-common v0.17.0 at 046e1ed; to be released in 0.2.0, specs/051)
- **Date**: 2026-11-28
- **Author**: hugr lab
- **Asked by**: the owner (2026-11-28). Computed parameters ship only when mssql restores real backups from
  SQL Server 2017 to 2025 through tresor. (2017 relaxed for tresor's release, the owner 2026-11-29: see *Open*) The service is a universal secrets server: it only stores secrets and gives
  access to them, and knows nothing of secret types. No public params: a consumer chooses by scope.
- **Amends**: specs/048 (`unwrap`, public params, where the key lives). **tresor**: the DuckDB type
  `tresor_unwrap_key`. **Spans**: tresor-server (the service: v1.5,
  1024, key references, KMS keys), mssql-extension spec 087 (the consumer: EKM's backup header, fixtures)

## Summary

specs/048's `unwrap` reads only backups whose key is wrapped with RSA-OAEP, which means SQL Server 2025. SQL Server
2017-2022 wrap it with PKCS#1 v1.5, so their backups cannot be read through tresor at all. This spec makes `unwrap`
serve every version:
- **PKCS#1 v1.5**, decrypted with implicit rejection, after OAEP;
- **RSA 1024** as well as 2048-4096;
- **keys in EKM**: a backup encrypted by an `ASYMMETRIC KEY` held in Azure Key Vault through SQL Server Connector.
  The service unwraps it in Key Vault, so the key never leaves it.

It also takes secret types out of the protocol and the services. An operation and its parameters define what a
service does, and the secret's type is the client's business. 048's public params go: a consumer chooses by scope and
checks each candidate it fetches. The private key is a secret of the service's own type `tresor_unwrap_key` (never
served), a vault reference, or a KMS key.

## Design

### The param holds the reference: `private_key = 'mint+unwrap://…'` (the owner, 2026-11-28)

mssql-extension proposed and the owner accepted: a secret's param is either its material or the reference to the
operation that computes it. A backup key always has `certificate(s)` + `private_key`. Mode B holds the key, and mode A
holds `private_key = 'mint+unwrap://key/<name>'`. There is no `unwrap` param, and so no "neither" case.
- **The contract:** `secret_compute::IsComputed(value, operation)`. The consumer asks for the operation it expects
  (`IsComputed(value, "unwrap")`), so another reference never reads as it.
- **The protocol:** the mint request carries `operation`, which the client derives from the value it read. The
  service checks it against the stored reference, and a mismatch is `404`.
- **SQL:** `corp.mint(secret, 'private_key', input [, context])` stays, gated by `allow_unredacted_secrets` like any
  view of material, with `use` as the right.
- **Permissions:** writing a reference needs `update` on the key secret, computing needs `use` on the referencing
  secret, and the key secret is never served. Secrets with references are written only by administrators, whose
  trust is bounded by what the service may read (tresor-server keeps its `ref+` sources narrow).
- **`KEYS`** of `tresor_unwrap_key` is the keys' text (one PEM, or several one after another), a `VARCHAR`. A list
  arrives as its text and is refused by a fixed message. DuckDB's cast of a string to a list would quote the key in
  its error, so `KEYS` is never declared as a list.

### No `operations`, no marker: the reference is the sign

The owner decided (2026-11-28) that a computed param keeps the service's reference as its value:
`unwrap = 'mint+unwrap://key/<name>'` (or `ref+…`, `azkv/…`). The operation's name is the param's name, so the
sign is `mint+<param>://`, not any `mint+`: generated params (`mint+login://…`) are the service's to resolve and
never reach a client.
- **The protocol:** material's `operations` goes, and so does the case "both a param and computed".
- **The contract:** duckdb-ext-common's `secret_compute.hpp` replaces `MARKER = "computed"` with
  `IsComputed(param, value)`. v0.17.0 was never released, so its tag moves; the stamp stays at version 1.
- **The client:** tresor keeps the value as served; a secret written back keeps its reference.
- **The consumer:** mssql checks `IsComputed("unwrap", value)`.

### The flow, agreed with the owner (2026-11-28)

One reading order serves both modes:
1. The administrator writes the key and the secrets once, with grants of `use` on the backup secrets only:
   - mode A: a `tresor_unwrap_key` secret, plus backup secrets with `UNWRAP 'mint+unwrap://key/<name>'`;
   - mode B: backup secrets with `private_key` and `password`, as a value or a `ref+` reference.
2. mssql reads the backup's header: the certificate's thumbprint and the wrapped key.
3. mssql takes the `mssql_backup_key` secrets of the longest scope that matches the path, and only those: a
   shorter scope's are never fetched, as in DuckDB's own lookup (087 D3). It fetches each by name and takes the one
   whose certificates hold the thumbprint. A file that none of them holds is refused. The fetched secret is one of three kinds:
   - **`private_key = 'mint+unwrap://…'`** (mode A): steps 4-6;
   - **`private_key` the key itself** (mode B): mssql unwraps locally (OAEP, then v1.5 with implicit rejection),
     having checked that the key is the certificate's. A `ref+` in the service is resolved when the material is
     served, so tresor and mssql see the key either way;
   - **neither**: refused, naming the secret.
4. mssql asks `secret_compute` for the secret's storage, the secret, `unwrap`, the wrapped key and
   `context.thumbprint`. tresor:
   - checks that a statement is running, the param holds `mint+unwrap://`, `capabilities.mint` and the input's
     size, and sends the operation the value names;
   - checks its cache;
   - sends `POST /v1/secrets/{name}/mint` as the caller (under a duckdb-acl session, the server with the user's
     grants).
5. The service:
   1. checks `use` and finds the certificate by thumbprint, or tries them all;
   2. takes the private key from the `tresor_unwrap_key` secret or its `ref+`, or decrypts in the KMS;
   3. reverses the bytes and decrypts: OAEP, then v1.5 with implicit rejection (OAEP only in a KMS);
   4. checks the PLAINTEXTKEYBLOB;
   5. answers `200 {value}`, or one `422`;
   6. audits the call, never the input or the value.
6. tresor hands mssql the 44 bytes in a wiped buffer. mssql takes the content key and reads the backup: one mint per
   key layer per open.

### `unwrap`, type-neutral

`unwrap` is defined by the params of the secret it reads, whatever the secret's type:
- `certificates` (`VARCHAR[]`, base64 DER) or `certificate`, and their SHA-1 thumbprints `thumbprints` or
  `thumbprint`. These are the keys it may use, as in 048.
- For EKM: `thumbprints` alone (the asymmetric keys' thumbprints from `sys.asymmetric_keys`), with an `azkv`
  reference and no certificates (*EKM*).

A conformance test keeps using `mssql_backup_key`, because that is the client's type, not the service's. The
reference server also stops treating `mssql_backup_key` specially:
- its public params go (*No public params*);
- it no longer refuses the marker `computed` at write. The owner decided that nothing refuses a value by its
  content: `computed` is an ordinary string to the service and to the client alike.

### Decryption

- **Order.** The service tries RSA-OAEP with SHA-256 (hash and MGF1, no label) first, then PKCS#1 v1.5.
- **Uniform cost.** Every path that does not end in `200` costs both paddings for every key it plans to try. That
  covers a bad OAEP, a valid OAEP that is not a blob, and the loop over keys when there is no thumbprint. So the
  time of a failure tells nothing of where it failed. Only a success's time can tell which padding it used, and that
  reveals nothing secret.
  - Go's `DecryptOAEP` checks are constant-time, so Manger's attack is closed.
  - The reference server's "one RSA decryption per key" becomes two.
- **v1.5 only with implicit rejection.** A v1.5 padding failure MUST NOT be distinguishable from a wrong
  PLAINTEXTKEYBLOB:
  - Go: `rsa.DecryptPKCS1v15SessionKey` with a 44-byte decoy, fresh from `crypto/rand` on every call. It requires
    exactly 44 bytes, the size of SQL Server's PLAINTEXTKEYBLOB (the 12-byte header, the key and zeros), as measured
    for 2019-2025.
  - OpenSSL 3.2+: implicit rejection gives a synthetic message of pseudorandom length. That fails the same header
    check.
  - The header check that follows does not branch on the decoy's content.
  - It is one `422 invalid_input`, under the same rate limit and audit.
- **`context.padding`** (optional): `oaep-sha256` or `pkcs1v15`. It MAY restrict the decryption to one step. A hint
  that does not match the input, or an unknown value, is the same `422`. mssql does not send it, because it cannot
  tell the padding before the unwrap: the header that carries the version is itself encrypted. A 048 service ignores
  it, since a service MAY ignore a `context` key it does not know.
- **Where v1.5 is allowed.** Only where the service performs the RSA operation itself, i.e. with a private key it
  reads (*Where the key lives*). A key management service that reveals a padding failure, by its answer or its
  time, serves OAEP only:
  - AWS and GCP KMS decrypt OAEP only;
  - Key Vault's RSA1_5 and Transit's v1.5 are not used.

  If SQL Server Connector's wrap proves to be v1.5, the owner decides again on v1.5 through Key Vault, with that
  measurement.
- **v1.5 is optional for a service.** A 048 service stays conformant, and the suite tests v1.5 behind an env gate.
- **Key sizes: 1024-4096 bits** (a modulus of 128-512 bytes, as 048 already says).
  - A 1024-bit key can only be one the service reads, not a KMS key: Key Vault and AWS KMS hold no RSA under 2048.
  - Go accepts 1024 (the minimum is inclusive). A service that runs Go under `GODEBUG=fips140=only` refuses both
    v1.5 and keys under 2048, so it must not run so, or must refuse to start.
  - A service refuses a key outside 1024-4096 bits by name, where it takes the key in. For a key behind a reference,
    that is at the first mint, as `500 service_error` with the key's size in its own log.
  - An input whose size is not the key's modulus is `422`.

### Where the key lives

How a service stores what computes a parameter stays its own (048), but both servers now use the same forms, and the
conformance suite seeds them. There is no admin command or import of the service's own. A key is written like any
secret:
- **`mint+unwrap://key/<name>`**: the private keys are a secret of the **service's own type `tresor_unwrap_key`**,
  like tresor-server's `tresor_service_login`. It is a type of the service itself, not of a consumer.
  - **Shape:** param `keys`, `VARCHAR[]` of PEM or base64 PKCS#8 / PKCS#1. A value may be a `ref+` reference.
    `keys` is redacted.
  - **Never served.** Such a secret is never listed, a read of its material is `404`, and a grant on it is refused.
    So no grant can hand the key to a client by mistake, which an ordinary secret could. The service reads it
    itself for the mint, and the caller needs `use` only on the secret it mints from.
  - **Written** by an administrator, with an ordinary `PUT` or `CREATE PERSISTENT SECRET … IN corp (TYPE
    tresor_unwrap_key, KEYS [...])`. For the latter, tresor registers the type `tresor_unwrap_key` in DuckDB: one
    param `keys`, redacted, and no lookup scope, so DuckDB never picks it. The PEMs pass through the
    administrator's DuckDB once, as any secret they create.
  - **Checks at write:**
    - A write that references `key/<name>` MUST be refused unless the writer holds `update` on that key secret.
      Otherwise anyone allowed to create a secret could compute with a key they cannot manage. This is a check of
      permissions, not of a value.
    - A certificate that matches none of the `keys` is not refused at write: such an unwrap is `422`, as any. The
      owner's rule: a service checks the values of its own types only (`tresor_service_login`, `tresor_unwrap_key`:
      `keys` parsed, RSA, 1024-4096 bits). Every other type's values are the business of the extension that owns
      it, and neither a service nor tresor checks them by content.
- **`mint+unwrap://ref+<source>`** (tresor-server): the private key read straight from a vault reference (Key Vault
  secret, OpenBao, AWS, GCP, Kubernetes), under the same allowlist as any `ref+`. It is read at each mint and never
  stored.
- **`mint+unwrap://azkv/<vault>/<key>`** (tresor-server): a KMS key, decrypted in the KMS. OAEP only.

In the first two, the service performs the RSA operation (OAEP, then v1.5). The words "imported by tresor-server's
own admin command" leave 048.

The protocol gains one rule: a service MAY keep types of its own that it never lists, never serves as material,
and refuses grants on. `tresor_unwrap_key` and tresor-server's `tresor_service_login` are examples.

`KEYS` may be one PEM as a `VARCHAR` or a list. The docs of both projects say that `CREATE SECRET … KEYS [...]` passes
the PEM through the administrator's DuckDB. Where that is unwanted, `keys` holds a `ref+` reference (the key stays in
the vault), or the key is written in tresor-server's console.

The reference server drops `unwrap_keys` (its configuration's PEM files) and takes `tresor_unwrap_key` secrets
through `PUT`, as tresor-server does. `test_keycloak.sh` seeds `conformance_backup_keys` first:
`{"type":"tresor_unwrap_key","params":{"keys":{"type":"VARCHAR[]","value":[<the PEMs of test/data/mint>]}},
"redact_keys":["keys"]}`. Then it seeds the backup secrets, with `TRESOR_CONFORMANCE_MINT_REF` defaulting to
`mint+unwrap://key/conformance_backup_keys`, the same for both servers.

### EKM (`ASYMMETRIC KEY` in Azure Key Vault)

A backup `WITH ENCRYPTION (… SERVER ASYMMETRIC KEY = k)`, and a TDE database whose protector is such a key, have
their key wrapped by an asymmetric key held by an EKM provider. SQL Server Connector keeps it in Azure Key Vault.
`unwrap` serves it by unwrapping in Key Vault (tresor-server's `mint+unwrap://azkv/<vault>/<key>`), so the key never
leaves Key Vault, which holds it non-exportable.

Measured by mssql-extension (2026-11-28, SQL Server 2022 CU25, Connector 15.0.2000.440, Key Vault):
- **The identifier.** The header carries a 20-byte thumbprint where a certificate's is. It equals
  `sys.asymmetric_keys.thumbprint`, and it is not derivable from the public key: no SHA-1, SHA-256 or MD5 form of
  any encoding matched. So the context key is `thumbprint`, as for certificates. The secret lists `thumbprints`,
  which the operator copies from `sys.asymmetric_keys`, and no certificates.
- **The blob.** The same 44-byte PLAINTEXTKEYBLOB, the modulus's size (256 or 384), reversed as for a certificate.
- **The padding: RSA-OAEP with SHA-1** (Key Vault's `RSA-OAEP`). OAEP-256 and RSA1_5 fail on every blob. For a KMS
  key, the padding is the one its provider uses: for EKM through Key Vault, OAEP-SHA1. v1.5 through Key Vault does
  not arise.
- **The keys for this case.** The secret's `thumbprints` and its `azkv` reference: the operator binds the two. The
  OAEP check and the blob check confirm a result.
- **Fixtures.** 9 vectors with their backups, which verify only against the live vault (non-exportable keys). They
  belong to tresor-server's live test on the Azure stand, not to the reference server, which has no KMS.

### No public params

048's public params (a descriptor's `public`: thumbprints shown in the listing) are **removed**, by the owner's
decision. They were never released (0.2.0 was withdrawn).

A consumer chooses by scope and checks each candidate:
1. It takes the secrets of the longest scope that matches the backup's path, and only those, as DuckDB's own
   lookup does.
2. It fetches each one by name.
3. It checks the thumbprints or certificates in the fetched material, and takes the first that holds the backup's
   certificate.

A caller allowed to fetch a secret may see it, so fetching a candidate that does not match reveals nothing it
could not ask for.

What goes:
- `public` in protocol.md's descriptor;
- the reference server's `public_params` and its built-in list for `mssql_backup_key`;
- tresor's `public` column in `corp.secrets()`, and public values in `duckdb_secrets()`;
- the conformance checks of `public`;
- tresor-server#119's `public_params`.

### Mode B: delivered keys

A secret can hold the certificate and its private key as ordinary params, in mssql's stored form:
- `certificate` (base64 DER), `private_key` (base64 of the container: PEM, PVK, PFX or bare PKCS#8 DER) and
  `password`. These are the names mssql's type serves back through its deserializer. `CREATE SECRET`'s
  `CERTIFICATE_DATA` and `PRIVATE_KEY_DATA` become them.
- `private_key` and `password` are redacted.
- The service holds the material, or references it (`ref+azkv://…`, `ref+vault://…`).
- mssql unwraps locally, and checks that the key is the certificate's.

The protocol needs nothing for it. The docs say mode A (computed) is the stronger one, because in mode B the key
reaches the DuckDB process's memory.

### protocol.md, in one PR with the reference server

- **Descriptor**: `public` goes.
- **Computed parameters.**
  - `context` gains `padding`.
  - The failure causes: "bad padding" now covers both paddings.
  - The audit adds the key size and the padding used.
- **`unwrap`.**
  - "for a secret holding SQL Server's backup certificates (`mssql_backup_key`)" becomes the params it reads.
  - "never PKCS#1 v1.5" becomes "OAEP, then MAY PKCS#1 v1.5, only with implicit rejection, and only where the
    service performs the RSA operation".
  - "OAEP's check tells the right one" becomes "the blob's check tells the right one".
  - *Keys* admits EKM's keys, once measured.
- **Secrets**: a service's own types (`tresor_unwrap_key`, `tresor_service_login`), never listed, never served,
  never granted.
- **Conformance**: a v1.5 vector behind its gate; no `public`.

## Enforcement & security

- **One failure for the computation**, as in 048, now with the same cost on every failing path (*Decryption*).
- **The v1.5 risk.** A padding oracle would give raw RSA private-key operations on chosen input: signing with the
  certificate's key, or decrypting anything else it wraps. Implicit rejection with the uniform cost closes that
  oracle. The rate limit and the `use` grant only bound who may try. Unwrapping the backup's own blob is not the
  risk, since `use` already allows that. KMS keys stay OAEP only until a measurement says otherwise.
- **Scope, for the docs.** `use` on a backup certificate's secret unwraps any PLAINTEXTKEYBLOB-shaped ciphertext that
  certificate wraps. That may include SQL Server symmetric keys created `ENCRYPTION BY CERTIFICATE` (not verified to
  share the format). A certificate shared across purposes shares its `use` too.
- **A 1024-bit key** is accepted, because refusing it protects nothing: the backup is already wrapped by it. The
  audit row carries the key size, so an operator sees such keys.
- **A key secret** (`tresor_unwrap_key`) is never listed, never material and never granted, and only a writer who
  holds `update` on it can reference it.

## Testing

- **The reference server**: the 2019 and 2022 vectors in `test/data/mint/v15`, with their provenance in its README.
  That is 5 vectors per version (3 backup keys and 2 TDE DEKs), each a wrapped blob and the expected blob, plus each
  version's two test-only certificates and their keys. All of them are checked to unwrap under v1.5 only.
- **Each of these gives the same answer** and the same cost (both paddings per key):
  - an OAEP-valid input that is not a blob;
  - a v1.5-conformant input that is not 44 bytes;
  - v1.5, 44 bytes, with a bad header;
  - a bad padding.
- **Also**:
  - v1.5 without a thumbprint, over two keys;
  - a secret mixing 1024- and 2048-bit keys;
  - `context.padding` matching, not matching, and unknown;
  - a key outside 1024-4096;
  - `tresor_unwrap_key`: not listed, a read is `404`, a grant refused; referenced without `update` on it (refused);
    a certificate that matches none of its `keys` (accepted at write, `422` at mint);
  - the marker `computed` is written and stored as any string (no refusal by value).
- **Conformance** (`test/sql/conformance/mint.test`):
  - a v1.5 vector, when its env var says the service serves v1.5;
  - no `public` on any descriptor;
  - the key secret seeded by `test_keycloak.sh` for both servers.
- **The acceptance**, which is the release gate (agreed with mssql-extension and tresor-server):
  - **SQL Server 2017, 2019, 2022 and 2025.** For each version:
    - all algorithms (AES-128, AES-192, AES-256, TRIPLE_DES_3KEY), and ZSTD for 2025;
    - CHECKSUM and NO_CHECKSUM, striped, a second certificate, a differential over its full;
    - TDE in every form, a rotated DEK;
    - EKM through Key Vault: `WITH ENCRYPTION` by an asymmetric key, and TDE with a Key Vault protector, on every
      version Connector supports (2017-2025);
  - **mode A** (computed) and **mode B** (delivered: PEM, PVK, PFX and bare PKCS#8 DER, each with and without a
    password, as `*_data` / stored params only, with no files);
  - **direct login**, and a **duckdb-acl session** on hugr-node;
  - **checks:**
    - every read matches the read with local keys and plain_full;
    - `mssql_backup_info` equals RESTORE;
    - the mints per open are as expected: one per key layer (the backup key, plus the DEK for TDE), shared by a
      striped set's families and by a history read's files, keyed by storage, secret, thumbprint and blob;
  - **negatives:** revoked `use` in a live session, an unknown certificate, `429`, a wrong-size input, a key that
    does not match its certificate (B);
  - **servers:** tresor-server (keys in a `tresor_unwrap_key` secret and behind a vault reference, plus a temporary Azure stand for
    Key Vault and EKM), and the same run against the reference server.

## Open

1. **2017 fixtures** are mssql-extension's (its spec 087), generated on an x86 host because the image does not start
   under Rosetta. They do not hold up tresor's release (the owner, 2026-11-29): the service unwraps 2017's blob with
   the same paddings as 2019's, and the backup's format is mssql's to read.
