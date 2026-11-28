# Spec 050: `unwrap` for every SQL Server backup - PKCS#1 v1.5, RSA 1024, EKM keys; a service that knows no types

- **Status**: draft (the EKM part waits for mssql-extension's measurement; see *Open*)
- **Date**: 2026-11-28
- **Author**: hugr lab
- **Asked by**: the owner (2026-11-28). Computed parameters ship only when mssql restores real backups from
  SQL Server 2017 to 2025 through tresor. The service only stores secrets and gives access to them: it knows nothing
  of secret types.
- **Amends**: specs/048 (`unwrap`, public params). **Spans**: tresor-server (the service: v1.5, 1024, KMS keys),
  mssql-extension spec 087 (the consumer: EKM's backup header, fixtures)

## Summary

specs/048's `unwrap` reads only backups whose key is wrapped with RSA-OAEP, which means SQL Server 2025. SQL Server
2017-2022 wrap it with PKCS#1 v1.5, so their backups cannot be read through tresor at all. This spec makes `unwrap`
serve every version:
- **PKCS#1 v1.5**, decrypted with implicit rejection, after OAEP;
- **RSA 1024** as well as 2048-4096;
- **keys in EKM**: a backup encrypted by an `ASYMMETRIC KEY` held in Azure Key Vault through SQL Server Connector.
  The service unwraps it in Key Vault, so the key never leaves it.

It also removes secret types from the protocol. An operation and its parameters define what a service does; the
secret's type is the client's. Public params stop being "by type".

## Design

### `unwrap`, type-neutral (protocol.md)

`unwrap` is defined by the params of the secret it reads, whatever the secret's type:
- `certificates` (`VARCHAR[]`, base64 DER) or `certificate`, and their SHA-1 thumbprints `thumbprints` or
  `thumbprint`. These are the keys it may use, as in 048.
- for EKM, the asymmetric key's identifier and its public key: the param names are fixed after the measurement (*Open*).

The words "a secret holding SQL Server's backup certificates (`mssql_backup_key`)" and "tresor-server: by the
secret's type" leave protocol.md. A conformance test keeps using `mssql_backup_key`, because that is the client's
type, not the service's.

### Decryption

- **Order.** The service tries RSA-OAEP with SHA-256 (hash and MGF1, no label) first, then PKCS#1 v1.5. A service
  that fails OAEP always runs the v1.5 step too, so the time of a failure does not tell at which step it failed. An
  optional `context.padding` (`oaep-sha256` | `pkcs1v15`) MAY restrict it to one step. A hint that does not match
  the input is the same `422`. mssql does not send it: it cannot tell the
  padding before the unwrap, because the header that carries the version is itself encrypted.
- **v1.5 only with implicit rejection.** A v1.5 padding failure MUST NOT be distinguishable from a wrong
  PLAINTEXTKEYBLOB. The service goes on with a pseudorandom value of the blob's size. The decoy's size is the blob's,
  44 bytes: SQL Server's PLAINTEXTKEYBLOB is always 44 bytes (the 12-byte header, the key and zeros). Use Go's
  `rsa.DecryptPKCS1v15SessionKey` with a random 44-byte decoy, or OpenSSL 3.2+ implicit rejection. The header check
  then fails the same way. It is one `422 invalid_input`, under the same rate limit and audit.
- **Where v1.5 is allowed.** Only where the service performs the RSA operation itself, i.e. with a private key it
  reads (*Where the key lives*).
  A key management service that reveals a padding failure (by its answer or its time) serves OAEP only. Today that
  is every KMS: AWS and GCP decrypt OAEP only, Key Vault's RSA1_5 and Transit are not used. If SQL Server
  Connector's wrap proves to be v1.5, the owner decides on v1.5 through Key Vault again, with that measurement.
- **Key sizes**: 1024-4096 bits (a modulus of 128-512 bytes, as 048). A 1024-bit key can only be one the service reads, not a
  KMS key, because Key Vault and AWS KMS hold no RSA under 2048. A service refuses a key outside 1024-4096 bits where it takes the key in (an import or a write), by
  name. An input
  whose size is not the key's modulus is `422`.

### Where the key lives

How a service stores what computes a parameter stays its own (048). Both servers now use one form, and the
conformance suite seeds it. The service is a universal store, so there is no key type or admin command of its own:
- **`mint+unwrap://secret/<name>#<param>`**: the private keys are in another secret of the service, in that
  param, PEM or PKCS#8. The param may be a list, for a secret that lists several certificates. The secret is written
  with an ordinary `PUT` by an administrator. Its param is redacted, and it carries no grants, so nobody reads it as
  material. The service reads it itself for the mint, and the caller needs `use` only on the secret it mints from.
  A write that references `secret/<name>` MUST be refused unless the writer holds `update` on that secret. Otherwise
  anyone allowed to create a secret could compute with a key they cannot manage.
- **`mint+unwrap://ref+<source>`** (tresor-server): the private key behind a vault reference (Key Vault secret,
  OpenBao, AWS, GCP, Kubernetes), under the same allowlist as any `ref+`, read at each mint and never stored.
- **`mint+unwrap://azkv/<vault>/<key>`** (tresor-server): a KMS key, decrypted in the KMS. OAEP only.

In the first two the service performs the RSA operation (OAEP, then v1.5). The words "a key sealed in the service as
a record of its own type … imported by tresor-server's own admin command" leave 048. The reference server drops
`unwrap_keys` and `mint+unwrap://key/<name>` and takes `secret/<name>#<param>`. `test_keycloak.sh` seeds the key
secret first (`conformance_backup_keys`, param `keys`, the PEMs of `test/data/mint`), and then the backup secrets
that reference it. `TRESOR_CONFORMANCE_MINT_REF` defaults to `mint+unwrap://secret/conformance_backup_keys#keys`.

### EKM (`ASYMMETRIC KEY` in Azure Key Vault)

A backup `WITH ENCRYPTION (… SERVER ASYMMETRIC KEY = k)` has its key wrapped by an asymmetric key held by an EKM
provider. SQL Server Connector keeps that key in Azure Key Vault. `unwrap` serves it by unwrapping in Key Vault
(tresor-server's phase 2, `mint+unwrap://azkv/…`), and the key never leaves Key Vault.

The key is chosen by the asymmetric key's identifier instead of a certificate's thumbprint: a new `context` key and a
public param naming the identifiers a secret serves. *Open* lists what is measured before this is final.

### Public params, without types

Which params are public is no longer decided by the secret's type (048: "tresor-server: by the secret's type").
Two ways, for the owner to choose (*Open*):
- **(a) per secret, at write** (recommended): `public_keys` in `PUT` and `PATCH` (requires `update`). It is the list
  of params that holders of `use` see in the descriptor's `public`. The rules of 048 apply: never a redacted,
  generated or operation key; refused at write by name. In tresor it is `corp.set_public(secret, ['thumbprints',
  'certificates'])` after `CREATE PERSISTENT SECRET … IN corp`. DuckDB passes `CREATE SECRET`'s options only to the
  type's own function, so this cannot be an option there.
- **(b) the operator's configuration**, keyed by the type name as an opaque string. This is tresor-server#119's
  `public_params`. It needs no protocol change, but a type name stays the key. tresor-server keeps it only as an
  interim, until (a) is in protocol.md.

Either way the reference server loses its built-in list for `mssql_backup_key`. What mssql needs public for a
holder of `use` is the thumbprints (`thumbprints` or `thumbprint`), plus the EKM identifier once it is named. It reads
`certificates` only from the material. A secret with no public thumbprint is listed, but never chosen.

### Mode B: delivered keys

A secret that holds the certificate and its private key as ordinary params:
- `private_key` and `password` are redacted;
- the service references the material in a KMS or vault (`ref+azkv://…`, `ref+vault://…`) or seals it;
- mssql unwraps locally.

The protocol needs nothing for it. The docs say mode A (computed) is the stronger one, because in mode B the key
reaches the DuckDB process's memory.

## Enforcement & security

- One failure for the computation, as in 048. v1.5 adds a Bleichenbacher-style oracle risk: a padding oracle would
  give a private-key operation on chosen input. Implicit rejection, the uniform `422`, the rate limit and the `use`
  grant together close it for keys the service reads. KMS keys stay OAEP only until a measurement says otherwise.
- A 1024-bit key is accepted because refusing it protects nothing: the backup is already wrapped by it. The audit
  row carries the key size, so an operator sees such keys.

## Testing

- **The reference server**: the 2019 and 2022 vectors in `test/data/mint/v15`, with their provenance in its
  README. That is 5 vectors per version (3 backup keys and 2 TDE DEKs), each a wrapped blob and the expected blob,
  plus each version's two test-only certificates and their keys. All of them are checked to unwrap under v1.5 only.
  Also: OAEP then v1.5; the `context.padding` hint; a v1.5 padding failure answered like a wrong blob; a 1024-bit
  key; a key outside 1024-4096 refused where it is taken in.
- **Conformance** (test/sql/conformance/mint.test): a v1.5 vector when the service advertises it (an env var, as the
  others).
- **The acceptance**, which is the release gate (agreed with mssql-extension and tresor-server):
  - SQL Server 2017, 2019, 2022 and 2025. For each: all algorithms (AES-128, AES-192, AES-256, TRIPLE_DES_3KEY),
    ZSTD (2025), CHECKSUM and NO_CHECKSUM, striped, a second certificate, a differential over its full, TDE in every
    form, a rotated DEK, and EKM (2022 and 2025, through Key Vault);
  - mode A (computed) and mode B (delivered: PEM, PVK, PFX and bare PKCS#8 DER, each with and without a
    password);
  - direct login, and a duckdb-acl session on hugr-node;
  - every read must match the read with local keys and plain_full. `mssql_backup_info` must equal RESTORE. The mints
    per open must be as expected: one per key layer (the backup key, plus the DEK for TDE), shared by a striped set's
    families and by a history read's files, and keyed by storage, secret, thumbprint and blob;
  - negatives: revoked `use` in a live session, an unknown certificate, `429`, a wrong-size input, a key that does
    not match its certificate (B);
  - against tresor-server (keys in another secret and behind a vault reference, plus a temporary Azure stand for
    Key Vault), and the same run against the
    reference server.

## Open

1. **EKM: what identifies the key.** mssql measures this on Windows SQL Server with SQL Server Connector and Key
   Vault, producing fixtures for 2022 and 2025:
   - what the backup header carries for an asymmetric key: a thumbprint of the key, its name, or something else;
   - whether the wrapped blob is the same PLAINTEXTKEYBLOB, in the same byte order;
   - Connector's padding.

   Then: the `context` key, the public param, the wrap format, and possibly v1.5 through Key Vault (the owner's call).
2. **Public params: (a) or (b)** - the owner's call.
3. **2017 fixtures**: generated on an x86 host (a GitHub runner or hugr-node's host), because the image does not
   start under Rosetta.
