# Spec 060: `sign` - a computed parameter that signs with a key the service holds; keys the service makes

- **Status**: implemented (tresor-server 0.11.0, its spec 045; keys in cloud key services from 0.11.1, its spec 046);
  amended 2026-12-11 (the RSA key size in the algorithm's name, below)
- **Date**: 2026-12-11
- **Author**: hugr lab
- **Asked by**: tresor-server's session, for hugr-platform spec 021, which re-signs DuckDB extensions. The owner
  (2026-12-11) made the following decisions:
  - a general-purpose signing operation, not one only for extensions;
  - the protocol text alone;
  - no `key` in the answer;
  - the algorithm set by the secret, post-quantum included;
  - pure Ed25519;
  - ECDSA in DER;
  - no discovery list.

## Summary

A second mint operation beside `unwrap`: `sign`. The caller sends a digest, or for a pure algorithm the message. The
service signs it with a private key that never leaves the service, by the algorithm the secret names. It can sign
whatever the caller signs: a release, a document, a token. One use is hugr-platform re-signing DuckDB extensions with
the platform's key before its nodes load them, with the key in a vault and no operator holding it. A service may
also make the key itself (`mint+sign://generate`), so that no person ever holds a private half; rotation is the key
store's (`rotation_period`) or a new secret.

This is protocol text only. tresor's client already sends whatever operation a param's reference names
(`corp.mint`, `secret_compute`). The reference server does not serve `sign`; tresor-server serves it from 0.11.0
(its spec 045; below).

## Problem

A platform that signs what it ships needs a private key somewhere, and today that key sits with an operator or in a
CI secret. A secrets service already keeps keys that never leave it, for `unwrap`. With `sign`, a signer holds only
`use` on one secret, and every signature is audited.

## Design

`website/docs/protocol.md`, Computed parameters, gets a new `#### sign`. The secret defines the signature:
- **`algorithm`** (required, a plain param). It is a name from an open registry, so a new algorithm is a new name, not
  a change of shape:
  - `rsa-{2048,3072,4096}-pkcs1v15-{sha256,sha384,sha512}` and `rsa-{2048,3072,4096}-pss-{sha256,sha384,sha512}`
    (MGF1 with the same hash, a salt as long as the hash). The name carries the key's size, as `ecdsa-p256-sha256`
    and `ml-dsa-65` carry theirs. The amendment (the owner, 2026-12-11, after the merge, before anything served
    `sign`): `mint+sign://generate` must know what key to make, and `rsa-pkcs1v15-sha256` did not say (no more than
    JWA's `RS256`). A listed key must be exactly that size; this replaces "at least 2048 bits". DuckDB's extension
    signature is `rsa-2048-pkcs1v15-sha256`;
  - `ecdsa-p256-sha256` and `ecdsa-p384-sha384`, encoded as DER;
  - `ed25519`, pure, which takes the message;
  - `ml-dsa-44/65/87` (FIPS 204) and `slh-dsa-{sha2,shake}-{128,192,256}{s,f}` (FIPS 205), pure, which take the
    message;
  - HashML-DSA and HashSLH-DSA, which take a digest. Only the 15 pairings NIST registers are listed:
    `hash-ml-dsa-{44,65,87}-sha512`, `hash-slh-dsa-sha2-128{s,f}-sha256`, `hash-slh-dsa-sha2-{192,256}{s,f}-sha512`,
    `hash-slh-dsa-shake-128{s,f}-shake128` and `hash-slh-dsa-shake-{192,256}{s,f}-shake256`. None of them uses a
    pre-hash weaker than its set.
  - Names are lower case, matched exactly and never parsed.
  - A service refuses a secret naming an algorithm it does not serve (`422 invalid_secret`), so no discovery list is
    needed. `capabilities.mint` stays a boolean, because tresor 0.2 and 0.3 read anything else as false.
- **`public_keys`** (`VARCHAR[]`, base64 DER SubjectPublicKeyInfo, a plain param). Only these keys sign, and each must
  fit the algorithm: RSA keys of exactly the name's size, and for a `hash-` name the set's key with the pure set's OID.
  A key that does not parse or does not fit is refused at write. A key is named by the SHA-256 of its DER in hex, with
  or without `sha256:`.
- **`signature_context`** (optional; ML-DSA, SLH-DSA and their `hash-` forms only). This is FIPS 204/205's context
  string: the param's UTF-8 bytes, at most 255 bytes, so a binary context cannot be expressed. A longer one is
  refused at write. It is the secret owner's domain, never the caller's.
- A param of any name holds `mint+sign://…`, and the secret's `algorithm`, `public_keys` and `signature_context`
  serve every such param. protocol.md's general rule for writes now allows what an operation requires of its secret.

The request:
- `context.key` picks the key. Without it the secret's only key is used. It is required when the secret lists more
  than one, and a caller SHOULD always send it.
- The input is a digest whose size the algorithm's hash fixes, which the service does not hash again. For a pure
  algorithm the input is the message, from 0 to 64 KiB.

The answer:
- The value is the algorithm's signature. The input and the value each decode to at most 64 KiB, which leaves room
  for SLH-DSA-256f's 49856 bytes; the base64 text of that signature is longer. Before
  answering, the service verifies the signature with the chosen public key. If the backend's key is not that key's
  other half, the answer is `500 service_error`, never a signature. It fails for every input, so it is no oracle.
- The answer is the common `{"value", "cache_ttl"}`, with no `key` beside the value (the owner's choice): the request
  names the key, or the secret lists only one.
- An unknown `key`, a missing one where the secret lists more than one, or a digest of the wrong size is
  `invalid_input`, as for every operation.
- `cache_ttl` MAY be answered.
- The audit adds the fingerprint and the algorithm.
- Where the keys live is the service's own, as for `unwrap`.

**Signing keys** (the owner, 2026-12-11: in this spec, then simplified). A service MAY make a `sign` secret's key
itself, so a private half never exists outside it. This is for a platform whose installer or seed must create a
signing key that no person or job holds. Where the keys are made is the service's configuration: Vault/OpenBao
Transit, or its own sealed store.
- **Generation.**
  - The writer gives `algorithm` and the computed param `mint+sign://generate`, with no `public_keys`. Neither the
    writer nor the secret names the backend.
  - A service that cannot make keys of that algorithm refuses the write (`422`).
  - A write that does not store the secret leaves no key. A create that finds the secret (`412`) makes none.
- **`public_keys` is generated** from the store, which makes the secret dynamic:
  - in Transit, every live version, so a rotation or retirement made there shows at once;
  - in the service's own store, the one key;
  - it is listed in `redact_keys`, carries `expires_at` and is cached for about a minute;
  - the read fails with `503`/`403`/`500` and never returns an empty list;
  - Transit lists every version it still signs with, and the service signs with exactly the chosen version's
    `key_version`, never the latest.
  - The service never writes a param the writer did not give.
- **`rotation_period`** (for example `90d`) is valid only with `generate`, and only where the store rotates by itself
  (Transit's `auto_rotate_period`). Anywhere else it is `422`. The service hands it to the store at generation, and a
  replace that changes it is applied there. The service never rotates on its own. A caller of such a secret MUST
  always send `key`.
- **A replace keeps the keys.**
  - It may not give `public_keys`, change the algorithm or change the reference, so a secret never moves between keys
    the service made and keys made outside.
  - Material written back is refused for its generated `public_keys`.
- **The service's own store** holds one key the service made per secret. Rotating means a new secret, and retiring means
  deleting the old one. Verifiers trust both while they move.
- **Deleting the secret destroys its keys**, irreversibly. No route exports a private half, and keys are made
  non-exportable where the store can, so the service's backup is the only copy of the keys it made. A reference never
  names a key the service made for another secret.
- **No `/keys` routes and no `capabilities.keys`.** The owner dropped the rotate and retire operations. Rotation
  belongs to the key store (Transit), or to a new secret in the service's own store.

The protocol stays version 1: an operation is an addition a service may ignore. A service that does not serve `sign`
refuses a write that references it (`422 invalid_secret`), so no reader ever meets one.

## Enforcement & security

- `use` on a signing secret signs whatever its holder sends: to every verifier of the key, the holder speaks as the
  key. The page therefore says:
  - an administrator SHOULD grant it only to the role that signs;
  - a service's rule SHOULD NOT give it;
  - a key SHOULD sign for one purpose.
- The algorithm and the FIPS context string are the secret's, so a caller cannot pick another scheme or domain for
  the key.
- The private key never leaves the service. The signature is checked before the answer, which fails closed on a
  misconfigured backend.
- The audit keeps the input's SHA-256, as for every operation, never the input itself.
- **Signing keys.**
  - No route serves a private half.
  - Deleting the secret destroys its keys irreversibly, including in a store that keeps deleted keys for a while. A
    backup made before still holds them, and restoring one restores them.
  - A rotation in the store adds a version and switches nothing: the caller names the key.

## Testing

- Protocol text only: the docs build, with no broken anchors.
- The reference server does not serve `sign`, and the conformance suite does not drive it.
- tresor-server tests `sign` in Go (its specs 045 and 046):
  - against its sealed store, OpenBao 2.4.1 and Vault 2.1.1;
  - against fakes of the cloud key services at their REST or SDK boundary, and live against Azure Key Vault
    (2026-12-12, with the documented custom role only). Live runs against AWS KMS and Cloud KMS are still to come.

  tresor's conformance suite, pinned there at 55300ea, still passes on every state store it runs with (memory,
  SQLite, PostgreSQL, SQL Server, Kubernetes). It has no `sign` cases.

## Implemented in tresor-server

- **0.11.0** (its spec 045):
  - In its own sealed store it serves RSA PKCS#1 v1.5 and PSS, ECDSA P-256/P-384, Ed25519 and ML-DSA-44/65/87, the
    last with `signature_context` (in that store only). Other key stores serve fewer.
  - It refuses SLH-DSA and the `hash-` forms (`422 invalid_secret`): Go's standard library has neither SLH-DSA nor
    HashML-DSA, and the service verifies every signature before it answers.
  - It makes keys (`generate`) in its sealed store or in Vault/OpenBao Transit, where `rotation_period` becomes
    `auto_rotate_period`. Transit makes ML-DSA keys only in Vault Enterprise; community Vault and OpenBao refuse
    them, which the service answers `422`.
  - It attaches keys made outside: a key record (`mint+sign://key/<name>`) or an operator's Transit key
    (`mint+sign://transit/<mount>/<key>`, within its allowlist).
- **0.11.1** (its spec 046):
  - Keys can also live in Azure Key Vault, AWS KMS or Google Cloud KMS. They are made there, or attached: a key an
    operator made, through a configured source (`mint+sign://azkv/<vault>/<key>`, `…/aws/<key>`,
    `…/gcp/<project>/<location>/<keyring>/<key>`), within its allowlist's `sign_keys`.
  - Of the cloud stores only Key Vault rotates, so only it takes `rotation_period` (in whole days, at least 7), as
    Transit does. AWS and Google rotate no asymmetric key: there it is `422`, and rotating means a new secret.
  - The deletion delays, which the service documents:
    - AWS keeps a deleted key pending, unusable, for 7 days: the shortest window KMS allows, which the service asks
      for.
    - Google destroys a made key's versions after the key's destroy schedule: 30 days, Cloud KMS's default, since the
      service sets none. It never deletes the key's name.
    - Key Vault, when it refuses the purge (purge protection, or a role without `keys/purge/action`), keeps the key
      recoverable until its retention ends, and the service logs that.

    Within these windows the store's administrator can still restore a key. The service never signs with it again
    and has asked the store to delete it: the protocol's "also in a store that keeps deleted keys for a while".

## Alternatives considered

- **The caller choosing the algorithm** (a context key): rejected. The secret's owner fixes the scheme and domain.
- **Hashing on the service** (sending the file): rejected. Inputs are capped at 64 KiB, and a digest is all a
  prehashed signature needs. Pure algorithms take the message within that cap.
- **Ed25519ph**: rejected, because few verifiers and key services support it. Pure Ed25519 is what JWS, SSH and most
  verifiers check.
- **ECDSA as raw `r||s`**: rejected in favour of DER (X.509, OpenSSL, most verifiers). A JWS user converts.
- **A `key` field in the answer**: not needed.
- **The service appending to a stored `public_keys`** at generation and rotation: replaced by a generated
  `public_keys`. The service then writes nothing the writer did not give, and a rotation made in the key store shows
  at once.
- **Rotation as a replace** (`generate` again in a `PUT`): rejected.
- **`rotate`/`retire` routes (`/v1/secrets/{name}/keys`, `capabilities.keys`)**: written, then dropped by the owner.
  Rotation is the key store's (`rotation_period`, or an operator in Vault), or a new secret in the service's own store.
- **The service rotating by itself**: rejected by the owner. Only a store that rotates natively does.
- **A discovery list of algorithms**: not now. A write naming one the service does not serve is refused. A list
  would need a new field, because `capabilities.mint` must stay a boolean.
- **The reference server and the conformance suite now**: not now, by the owner's choice.

## Follow-ups

- **DuckDB consumers.**
  - duckdb-ext-common's `secret_compute` carries a value of at most 512 bytes (`ComputedValue::CAPACITY`). That
    covers RSA up to 4096 bits, ECDSA and Ed25519, but not ML-DSA or SLH-DSA.
  - `corp.mint` answers only with `allow_unredacted_secrets`.
  - A DuckDB-side signer of post-quantum signatures needs a larger contract value: a duckdb-ext-common change, specced
    when one is asked for.
- **The reference server's `sign` and `generate`**, and conformance cases for them, if a second service or the owner
  asks.
