# Changelog

## 1.0.0 - 2026-12-22

First release.

- Hashes: `_CE_Hash`, `_CE_HashHex`, `_CE_HashFile` (streamed), `_CE_Hmac`.
- Key derivation: `_CE_DeriveKey` (PBKDF2-HMAC-SHA256).
- Authenticated encryption: `_CE_Encrypt`, `_CE_Decrypt` (AES-GCM, 16/24/32-byte keys).
- Sealed format: `_CE_Seal`, `_CE_Open`, `_CE_SealFile`, `_CE_OpenFile`.
- Windows: `_CE_ProtectData`, `_CE_UnprotectData` (DPAPI).
- Utilities: `_CE_Equals` (constant time), `_CE_Random`.
- Self-test `T88_CryptEx.au3`: 32 checks, x86 and x64.
