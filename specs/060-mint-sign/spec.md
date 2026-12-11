# Spec 060: `sign` - a computed parameter that signs a digest with a key the service holds

- **Status**: accepted
- **Date**: 2026-12-11
- **Author**: hugr lab
- **Asked by**: tresor-server's session, for hugr-platform spec 021. The owner (2026-12-11) asked for a general-purpose
  signing operation, not one only for extensions, and for the protocol text alone.

## Summary

A second mint operation beside `unwrap`: `sign`. The caller sends a SHA-256 digest, and the service answers with a
signature made by a private key it holds. The key never leaves the service. The caller can sign anything: a release,
a document, a token. The first use is hugr-platform re-signing DuckDB extensions with the platform's key before its
nodes load them, with the key in a vault and no operator holding it. The change is protocol text only. tresor's
client already sends whatever operation a param's reference names (`corp.mint`, `secret_compute`). The reference
server does not serve `sign`, and tresor-server implements it (its spec 045).

## Problem

A platform that signs what it ships needs a private key somewhere, and today that key sits with an operator or in
a CI secret. A secrets service already keeps keys that never leave it for `unwrap`. With `sign`, a signer holds only
`use` on one secret, and every signature is audited.

## Design

`website/docs/protocol.md`, Computed parameters, a new `#### sign`:
- **The keys.**
  - The secret's `public_keys` param (`VARCHAR[]`, base64 DER SubjectPublicKeyInfo, as DuckDB's repository file
    lists keys) is served as a plain param to a `use` holder.
  - Only the listed keys sign, and during a rotation the list holds more than one.
  - A key is named by the SHA-256 of its DER in hex, with or without `sha256:`.
- **Input.** A 32-byte SHA-256 digest; the service hashes nothing.
- **Context.**
  - `key` names the key to sign with, and is required when more than one is listed.
  - `algorithm` is optional. This page defines `rsa-pkcs1v15-sha256`, the default; another scheme would come as an
    addition.
- **Value.**
  - The PKCS#1 v1.5 signature over the SHA-256 DigestInfo, as long as the modulus.
  - The service verifies it with the named public key before it answers. If the backend's key is not that key's
    other half, the answer is `500 service_error`, never a signature.
- **Failures.** A wrong size, an unknown or missing `key`, or a scheme the service does not serve: each is
  `invalid_input`, as for every operation.
- **Cache.** Signatures are deterministic, so `cache_ttl` MAY be answered.
- **Audit.** It adds the fingerprint, the size and the scheme.
- **The answer.** It is the common `{"value", "cache_ttl"}`, with no `key` beside the value (the owner's choice).
  The request names the key, or the secret lists one.
- **Where the keys live** is the service's own, as for `unwrap`.

The protocol stays version 1: an operation is an addition a service may ignore. A service that does not serve
`sign` refuses a write referencing it (`422 invalid_secret`, an operation it does not serve), so no reader meets one.

## Enforcement & security

- `use` on a signing secret signs whatever digest its holder sends. To every verifier of the key, its holder speaks
  as the key, so the page says a service grants it to the signer alone.
- The private key never leaves the service. Before it answers, the service checks the signature, which fails closed
  on a misconfigured backend.
- The digest is not secret, and the audit may keep it.

## Testing

- Protocol text only: the docs build, with no broken anchors.
- The reference server does not serve `sign`, and the conformance suite does not drive it.
- tresor-server tests `sign` in Go (its spec 045).

## Alternatives considered

- **Hashing on the service** (sending the file): rejected. Inputs are capped at 64 KiB, and the digest is all a
  signature needs.
- **A `key` field in the answer**: not needed, because the request names the key.
- **An extension-only operation**: rejected by the owner. Signing a digest is general.
- **The reference server and the conformance suite now**: not now, by the owner's choice. tresor's client needs no
  change for either: `corp.mint` sends the operation the reference names.

## Follow-ups

- The reference server's `sign` and a conformance case (`TRESOR_CONFORMANCE_MINT_SIGN`), if a second service or the
  owner asks.
- Other schemes (RSA-PSS, ECDSA) as additions to `algorithm`.
