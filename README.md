# CryptEx UDF

Authenticated cryptography for AutoIt, on Windows CNG (`bcrypt.dll`): hashes, HMAC,
PBKDF2, AES-GCM, a sealed blob format, sealed files and DPAPI - in pure AutoIt, with
no external dependency and no legacy CryptoAPI.

    #include "CryptEx.au3"

    ; a password-sealed blob (salt + PBKDF2 + AES-GCM inside)
    $blob = _CE_Seal("my secret", "my password")
    _CE_Open($blob, "my password", $data)   ; $data = "my secret"

## Why not Crypt.au3?

`Crypt.au3` is the legacy CryptoAPI wrapper shipped with AutoIt. It works, but it is
not a safe way to protect a secret. The differences that matter:

| Capability | `Crypt.au3` (legacy CryptoAPI) | `CryptEx.au3` (CNG) |
| --- | --- | --- |
| Authenticated encryption | no - CBC without MAC, malleable ciphertext | yes - AES-GCM (tag covers nonce + ciphertext) |
| Key derivation | one hash of the password (`MD5` by default), no salt, no iterations | PBKDF2-HMAC-SHA256 with a random salt and an iteration count |
| IV / nonce | never set -> null IV, deterministic ciphertext | fresh random nonce per call |
| High-level API | no - manage keys and buffers yourself | yes - `_CE_Seal` / `_CE_Open` (password to self-describing blob), `_CE_SealFile` |
| MAC (HMAC) | no | yes - `_CE_Hmac` |
| DPAPI protection | no | yes - `_CE_ProtectData` / `_CE_UnprotectData` |
| Constant-time compare | no | yes - `_CE_Equals` |
| File hashing | yes (512 KB blocks) | yes (1 MB blocks) |
| Randomness | `CryptGenRandom` (deprecated) | `BCryptGenRandom` |
| Algorithms offered | RC4, DES, RC2, 3DES, MD2, MD4, MD5, SHA-1... | SHA-256/384/512, AES-GCM only |
| Underlying library | CryptoAPI (obsolete for Microsoft) | CNG, the modern stack |
| Error contract | ad-hoc codes + `@extended` | documented `@error` 1-5 + `@extended` = NTSTATUS |

In one line: `Crypt.au3` answers "encrypt these bytes with this password" (no
integrity, deterministic output, dictionary-attackable key), `CryptEx.au3` answers
"protect this data" (slow key derivation, fresh nonce, tampering rejected).

## Requirements

Windows Vista or later, AutoIt 3.3.18 or later. Nothing else.

## Install

Copy `CryptEx.au3` next to your script (or in an Include folder) and `#include` it.

## Quick start

    #include "CryptEx.au3"

    ; hashes
    ConsoleWrite(_CE_HashHex("abc"))                          ; ba7816bf... (SHA-256)
    ConsoleWrite(_CE_HashHex("abc", "SHA512"))                ; 128 hex chars
    ConsoleWrite(_CE_HashHex(FileRead("big.bin")))            ; in memory
    ConsoleWrite(_CE_HashHex(_CE_HashFile("big.bin")))        ; streamed, constant memory

    ; MAC and key derivation
    $mac = _CE_Hmac("key", "message")
    $key = _CE_DeriveKey("password", _CE_Random(16), 120000) ; PBKDF2-HMAC-SHA256, 32 bytes

    ; authenticated encryption with a raw key
    $blob = _CE_Encrypt("data", $key)                        ; nonce & tag & ciphertext
    _CE_Decrypt($blob, $key, $plain)                         ; 1, or 0 with @error = 3

    ; the recommended API: password in, self-describing blob out
    $sealed = _CE_Seal("data", "password")
    _CE_Open($sealed, "password", $data)

    ; files
    _CE_SealFile("notes.txt", "notes.enc", "password")
    _CE_OpenFile("notes.enc", "notes.txt", "password")

    ; a secret bound to the Windows session (no password to remember)
    $prot = _CE_ProtectData("stored credential")
    _CE_UnprotectData($prot, $cred)

## API

| Group | Function | Role |
| --- | --- | --- |
| Keys | `_CE_DeriveKey($vPassword, $vSalt, $iIterations[, $iBytes])` | PBKDF2-HMAC-SHA256 |
| Hash | `_CE_Hash($vData[, $sAlg])` | digest (binary) |
| | `_CE_HashHex($vData[, $sAlg])` | digest as a hex string |
| | `_CE_HashFile($sPath[, $sAlg])` | digest of a file, streamed |
| | `_CE_Hmac($vKey, $vData[, $sAlg])` | keyed hash |
| Cipher | `_CE_Encrypt($vPlain, $vKey)` | AES-GCM, nonce and tag included |
| | `_CE_Decrypt($vBlob, $vKey, ByRef $vPlain)` | verifies the tag first |
| Seal | `_CE_Seal($vData, $vPassword[, $iIterations])` | password-based blob |
| | `_CE_Open($vBlob, $vPassword, ByRef $vData)` | decrypts and checks |
| | `_CE_SealFile($sIn, $sOut, $vPassword)` | file to sealed file |
| | `_CE_OpenFile($sIn, $sOut, $vPassword)` | sealed file to file |
| Windows | `_CE_ProtectData($vData)` | DPAPI (current user) |
| | `_CE_UnprotectData($vBlob, ByRef $vData)` | DPAPI reverse |
| Utility | `_CE_Equals($vA, $vB)` | constant-time comparison |
| | `_CE_Random($iBytes)` | cryptographically secure bytes |

The full header of each function is in `CryptEx.au3`.

## The sealed blob format

    "CE1" | salt (16) | iterations (4, little endian) | nonce (12) | tag (16) | ciphertext

The key is PBKDF2-HMAC-SHA256(password, salt, iterations), then AES-GCM. The same
password on different data gives different keys, salts and nonces; `_CE_Open`
checks the magic, re-derives the key and verifies the tag before returning anything.
A wrong password and a corrupted blob give the same error (3) - the tag cannot tell
them apart, and that is the point.

## Security notes

- The password is the weak link: use a long one. PBKDF2 slows brute force, it does not
  make it impossible.
- Nothing here protects against a compromised machine (a keylogger) - no library can.
- DPAPI blobs are bound to the user and machine: perfect for stored credentials, not
  for data you want to move.
- `_CE_SealFile` reads the file in memory (one-shot GCM): documents and saves, not
  multi-gigabyte media.
- Never compare tags, MACs or hashes with `==`: use `_CE_Equals`.

## Tests

`T88_CryptEx.au3` (with `_Lib.au3`) self-checks 32 properties: NIST SHA-256 vectors,
HMAC and PBKDF2 cross-checked against independent AutoIt implementations, GCM round
trips for 16/24/32-byte keys, tampering of ciphertext/tag/nonce rejected, wrong key
rejected without plaintext, sealed blob round trip and its error paths, sealed file
round trip, DPAPI round trip.

    AutoIt3.exe T88_CryptEx.au3      ; exit 0 = all passed

Passed 32/32 in x86 and x64 (AutoIt 3.3.18).

## Files

| File | Role |
| --- | --- |
| `CryptEx.au3` | the UDF |
| `T88_CryptEx.au3` | self-test |
| `_Lib.au3` | tiny test harness used by the self-test |
| `LICENSE` | MIT |
| `CHANGELOG.md` | versions |

## License

MIT - Copyright (c) 2026 Kalilou Sagnon (Numeric1). See `LICENSE`.
