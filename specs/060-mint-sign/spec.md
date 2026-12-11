# Spec 060: `sign` - a computed parameter that signs with a key the service holds; signing keys the service makes

- **Status**: accepted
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
also make the keys itself (`capabilities.keys`), list them, rotate them and retire them, so that no person ever holds
a private half.

This is protocol text only. tresor's client already sends whatever operation a param's reference names
(`corp.mint`, `secret_compute`). The reference server does not serve `sign`, and tresor-server is to serve it (its
spec 045).

## Problem

A platform that signs what it ships needs a private key somewhere, and today that key sits with an operator or in a
CI secret. A secrets service already keeps keys that never leave it, for `unwrap`. With `sign`, a signer holds only
`use` on one secret, and every signature is audited.

## Design

`website/docs/protocol.md`, Computed parameters, gets a new `#### sign`. The secret defines the signature:
- **`algorithm`** (required, a plain param). It is a name from an open registry, so a new algorithm is a new name, not
  a change of shape:
  - `rsa-pkcs1v15-sha256/384/512` and `rsa-pss-sha256/384/512` (MGF1 with the same hash, a salt as long as the hash);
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
  fit the algorithm: RSA keys of at least 2048 bits, and for a `hash-` name the set's key with the pure set's OID. A
  key that does not parse or does not fit is refused at write. A key is named by the SHA-256 of its DER in hex, with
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

**Signing keys** (the owner, 2026-12-11: in this spec). A service advertising `capabilities.keys` makes a `sign`
secret's keys itself, so a private half never exists outside it - for a platform whose installer or seed must create
a signing key no person or job holds:
- The writer gives `algorithm` and the computed param `mint+sign://generate`, with no `public_keys`. The service makes
  one key where its configuration keeps keys: its own sealed store, Vault/OpenBao Transit or Azure Key Vault. Neither
  the writer nor the secret names the backend. A backend that cannot make that algorithm refuses the write (`422`).
  A create that finds the secret (`412`) makes no key. A write that does not store the secret leaves no key.
- `public_keys` is generated on each read from where the keys live (a dynamic secret: `expires_at`, about a minute of
  cache, `503` and never an empty list when the store is unreachable). The service never writes a param the writer
  did not give. A rotation made in Vault itself shows at once.
- A replace keeps the keys. It may not give `public_keys`, change the algorithm or change the reference, so a secret
  never moves between keys the service made and keys made outside. Deleting the secret destroys its keys. No route
  exports a private half, so the service's backup is the only copy.
- `GET/POST /v1/secrets/{name}/keys` and `DELETE /v1/secrets/{name}/keys/{key}` each require `update`.
  - The `GET` answer's `managed` tells an administrator which kind of secret it is.
  - Rotation is an operation, not a replace a client must build: `POST` a key, let the verifiers trust it, sign
    naming it, then `DELETE` the old one.
  - The last key is not retired.
  - Keys made outside refuse `POST` and `DELETE` (`422 invalid_secret`). `GET` lists them with `managed: false`, which
    is an administrator's only view of them, since an administrator holds no `use`.
  - Rotate and retire bump the secret's `version` and take effect at once. They are audited as writes.
  - Rotate, retire, replace and delete of one secret are serialized, so the last-key rule holds however requests
    interleave.
  - A generated `public_keys` is in `redact_keys`, as every generated param. Material written back is refused for it.

The protocol stays version 1: an operation and the `/keys` resources are additions a service may ignore (the latter
advertised by `capabilities.keys`). A service that does not serve `sign`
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
  - `/keys` requires `update`, never `use`.
  - No route serves a private half.
  - Deleting the secret destroys every key it has, irreversibly, including in a store that keeps deleted keys for a
    while. A backup made before still holds them, and restoring one restores them.
  - A retire stops new signatures only. A signature a client cached runs out with its `cache_ttl`.

## Testing

- Protocol text only: the docs build, with no broken anchors.
- The reference server does not serve `sign`, and the conformance suite does not drive it.
- tresor-server is to test `sign` in Go (its spec 045).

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
- **Rotation as a replace** (`generate` again in a `PUT`): rejected by the owner. Rotation is an operation.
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
- **The reference server's `sign` and `/keys`** and conformance cases, if a second service or the owner asks.
