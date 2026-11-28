# PKCS#1 v1.5 unwrap vectors: SQL Server 2019 and 2022 (specs/050)

These are test-only keys and vectors from mssql-extension, under its MIT license. They were made on 2026-11-28 by
its `test/backup/gen/generate.sh` (`FIXTURES=encrypted`), on throwaway SQL Server 2019 and 2022 containers of the
digests in its `test/backup/gen/images.txt`.

The certificates were created by `encrypted.sql` for that run alone: they have no other use, and there is no
customer data. The private keys were converted here from that run's PVK files with OpenSSL's legacy provider. They
are committed unencrypted, which makes them public, like the 2025 samples in `..`.

Each vector, `<version>__<backup>__<layer>`:
- `.wrapped.bin`: the wrapped key as the backup stores it (little-endian);
- `.plaintextkeyblob.bin`: the 44-byte PLAINTEXTKEYBLOB it unwraps to.

Five vectors per version: three backup keys (AES-128, AES-256 and TRIPLE_DES_3KEY, wrapped by `enc_cert`) and two
TDE DEKs (AES-128 and AES-256, wrapped by `tde_cert`). All of them unwrap only under PKCS#1 v1.5, with the bytes
reversed, never under OAEP. The keys are RSA 2048 for 2019 and RSA 3072 for 2022.
