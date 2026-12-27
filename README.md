# KIRK Engine
Near complete implementation of the original kirk-engine

## Updates

* Updated with all known keys (Services 4/7)
* New support for Fuse based encryption/decryption (Services 5/8 and 6/9)
* New Support for Fuse based service 3 decryption and verification
* Updated services for Encryption for use with Service 1 and 3
* Corrected Service 0 to actual kbooti decryption algorithm - missing keys, see to-dos
* Updated Key Vault to be more consistent with actual processor
* Added support for Service 18 Cert Verify (CMAC really)
* Added ECDSA verification support for Service 3 (`kirk_CMD3`) and Service 10 (`kirk_CMD10`)
* Added ECDSA signing support for Service 1 and Service 3 Encryption (`kirk_CMD1ENC` and `kirk_CMD3ENC`)
* Added mask-ROM-accurate FIPS 186-2 PRNG engine and Service 15 (`kirk_CMD15` / `0x0F`) with simulated hardware TRNG registers, and synchronized PRNG usage across Services 4, 5, 6, 12, 14, and 16 (`kirk_CMD4`, `kirk_CMD5`, `kirk_CMD6`, `kirk_CMD12`, `kirk_CMD14`, `kirk_CMD16`)
* Added `kirk_init_from_cmd15` to initialize KIRK's exact internal mesh and PRNG state directly from real device fuse IDs (`0xBC100090`, `0xBC100094`) and a captured 28-byte `0x0F` response without calling `0x0F` or touching the TRNG
* Added hardware-accurate Service 2 (`kirk_CMD2`) re-encryption and CMAC/ECDSA re-signing (`mode 2 -> mode 3`) using placeholder `keyvault[3]` / `(Px2, Py2)` and `priv3`
* Audited all commands (`0x00`–`0x12`) against the mask ROM (`kirk-original-rom-perfect.bin`): corrected `KIRK11_NP`, `kirk_CMD0` CMAC range & exact-length decrypt, `kirk_CMD10` header-only verification, `kirk_CMD1`/`kirk_CMD3` unaligned `data_offset` hash alignment & exact output length, `kirk_CMD4`–`kirk_CMD9` `keyseed` bit-masking (`g_kirk4_strict_mode` global toggle, defaulting to open `0x00..0x7F`), and `ecdsa_verify` curve-point validation

## To-do

* Missing Key Vault keys 0, 1, and 3 (and Curve 1 public key `Px2, Py2` for ECDSA input verification in Service 2)

