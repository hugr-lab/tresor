# Test vectors for `unwrap` (tresor specs/048)

**Test-only material. These private keys are public: never use them for anything but tests.**

They are mssql-extension's public test vectors for SQL Server's wrapped keys (its spec 087, requirement R8),
copied here for the reference server's `unwrap` and the conformance suite:

- `sample_enc_cert.*`, `sample_tde_cert.*` - the certificates of mssql-extension's committed sample backups
  (`test/data/backup/encryption/`: RSA 3072, AES-256 - a backup's key and a TDE database's DEK); their PVKs
  converted to PEM (PKCS#8, unencrypted).
- `rsa2048.*`, `rsa3072.*`, `rsa4096.*` - synthetic certificates, each wrapping AES-128 / 192 / 256 and 3DES keys.

Each certificate is here as DER (`.cer`) and PEM (`.cert.pem`), its key as PEM (`.key.pem`). `vectors.json` lists
the 17 vectors: the name, the certificate's SHA-1 thumbprint, the wrapped key as the backup stores it
(`wrapped_hex_as_in_backup`, CryptoAPI's little-endian order, before the reversal), and the PLAINTEXTKEYBLOB it
unwraps to (`plaintextkeyblob_hex`, 44 bytes as SQL Server pads it), with the files of its certificate and key.
