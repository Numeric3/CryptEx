; #INDEX# =======================================================================================================================
; Title .........: CryptEx UDF
; AutoIt Version : 3.3.18+
; Language .......: English (ASCII code, English comments)
; Version ........: 1.0.0
; Modified .......: 2026-12-22
; Description ...: The crypto AutoIt deserves, on Windows CNG (bcrypt.dll): hashes, HMAC,
;                  PBKDF2 key derivation, authenticated encryption (AES-GCM), a sealed blob
;                  format (password -> encrypted + authenticated container), sealed files and
;                  DPAPI protection. No external dependency, no legacy CryptoAPI.
; Author ........: Kalilou Sagnon (Numeric1)
; Link ..........: https://github.com/Numeric3
; License .......: MIT, Copyright (c) 2026 Kalilou Sagnon. Keep this header in any copy.
; -------------------------------------------------------------------------------------------------------------------------------
; FUNCTION INDEX (alphabetical inside each group; the full header of each one is in the file)
;   Keys and passwords
;     _CE_DeriveKey($vPassword, $vSalt, $iIterations[, $iBytes])            : PBKDF2-HMAC-SHA256
;   Hashing
;     _CE_Hash($vData[, $sAlg])                                             : digest (binary)
;     _CE_HashFile($sPath[, $sAlg])                                         : digest of a file, streamed
;     _CE_HashHex($vData[, $sAlg])                                          : digest as a hex string
;     _CE_Hmac($vKey, $vData[, $sAlg])                                      : MAC (binary)
;   Encryption
;     _CE_Encrypt($vPlain, $vKey)                                           : AES-GCM, nonce & tag included
;     _CE_Decrypt($vBlob, $vKey, ByRef $vPlain)                             : verifies the tag
;   Sealed blobs (password based, the recommended API)
;     _CE_Seal($vData, $vPassword[, $iIterations])                          : salt + PBKDF2 + AES-GCM
;     _CE_Open($vBlob, $vPassword, ByRef $vData)                            : decrypts and checks
;     _CE_SealFile($sIn, $sOut, $vPassword)                                 : file to sealed file
;     _CE_OpenFile($sIn, $sOut, $vPassword)                                 : sealed file to file
;   Windows protection
;     _CE_ProtectData($vData)                                              : DPAPI (current user)
;     _CE_UnprotectData($vBlob, ByRef $vData)                               : DPAPI reverse
;   Utilities
;     _CE_Equals($vA, $vB)                                                 : constant-time compare
;     _CE_Random($iBytes)                                                  : cryptographically secure bytes
; -------------------------------------------------------------------------------------------------------------------------------
; ===============================================================================================================================
; Requirements: Windows Vista or later (bcrypt.dll, crypt32.dll for DPAPI). No external dependency.
;
; Design notes:
;   WHY CNG AND NOT Crypt.au3
;     The legacy CryptoAPI UDF derives a key from one MD5 of the password, has no
;     authenticated mode and no IV control (see the review). CNG is the modern Windows
;     crypto stack: real AEAD (AES-GCM), PBKDF2, HMAC, SHA-2.
;   WHAT IS AUTHENTICATED
;     _CE_Encrypt returns nonce (12 bytes) & tag (16) & ciphertext. The tag covers the
;     ciphertext and the nonce: a modified byte anywhere is rejected by _CE_Decrypt.
;   SEALED BLOB FORMAT ("CE1")
;     magic "CE1" | salt (16) | iterations (4, little endian) | nonce (12) | tag (16) | ciphertext
;     The key is PBKDF2-HMAC-SHA256(password, salt, iterations), so the same password
;     on different data gives different keys and ciphertexts. _CE_Open checks the
;     magic, re-derives the key and verifies the tag before returning anything.
;   WHAT IS NEVER DONE
;     No ECB, no unauthenticated decryption, no MD5/SHA1 for security (they are not even
;     offered), no key stored anywhere, no secret in the environment.
;   ERRORS
;     @error = 1 DllCall/CNG failure, 2 bad argument, 3 wrong key or corrupted blob
;     (authentication), 4 file or format error, 5 bad header. @extended carries the
;     NTSTATUS or the Win32 error when there is one.
; ===============================================================================================================================

#include-once
#include <FileConstants.au3>

; BCRYPT constants used here
Global Const $CE_BCRYPT_USE_SYSTEM_PREFERRED_RNG = 2
Global Const $CE_BCRYPT_ALG_HANDLE_HMAC_FLAG = 0x00000008
Global Const $CE_SEAL_MAGIC = "CE1"
Global Const $CE_SEAL_ITERATIONS = 120000

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Random
; Description ...: Cryptographically secure random bytes (BCryptGenRandom, the system RNG).
; Syntax ........: _CE_Random($iBytes)
; Parameters ....: $iBytes - Number of bytes (>= 1).
; Return values .: Success: a binary of $iBytes bytes.
;                  Failure: Binary("") with @error = 1 (DllCall) or 2 (NTSTATUS in @extended).
; Author ........: Kalilou Sagnon
; Remarks .......: Never use AutoIt's Random() for keys, salts or nonces.
; Related .......: _CE_Encrypt, _CE_Seal
; ===============================================================================================================================
Func _CE_Random($iBytes)
	If $iBytes < 1 Then Return SetError(2, 0, Binary(""))
	Local $tBuf = DllStructCreate("byte[" & $iBytes & "]")
	Local $r = DllCall("bcrypt.dll", "long", "BCryptGenRandom", "ptr", 0, "ptr", DllStructGetPtr($tBuf), "ulong", $iBytes, "ulong", $CE_BCRYPT_USE_SYSTEM_PREFERRED_RNG)
	If @error Then Return SetError(1, 0, Binary(""))
	If $r[0] <> 0 Then Return SetError(2, $r[0], Binary(""))
	Return DllStructGetData($tBuf, 1)
EndFunc   ;==>_CE_Random

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Equals
; Description ...: Compares two secrets without short-circuit on the first differing byte
;                  (no early exit, so the time does not leak where they differ).
; Syntax ........: _CE_Equals($vA, $vB)
; Parameters ....: $vA, $vB - Strings or binaries.
; Return values .: True when equal (same length, same bytes), False otherwise.
; Author ........: Kalilou Sagnon
; Remarks .......: Use it for MACs, tags and password hashes - never == on a secret.
; ===============================================================================================================================
Func _CE_Equals($vA, $vB)
	Local $a = Binary($vA), $b = Binary($vB)
	Local $n = BinaryLen($a)
	If $n <> BinaryLen($b) Then Return False
	Local $iDiff = 0
	For $k = 1 To $n
		Local $iX = 0
		If BinaryMid($a, $k, 1) <> BinaryMid($b, $k, 1) Then $iX = 1
		$iDiff = BitOR($iDiff, $iX)
	Next
	Return $iDiff = 0
EndFunc   ;==>_CE_Equals

; --- Private: CNG plumbing -------------------------------------------------------------------
; Opens a hash provider; returns its HANDLE (0 with @error).
Func __CE_OpenAlg($sAlg, $bHmac = False)
	Local $iFlags = 0
	If $bHmac Then $iFlags = $CE_BCRYPT_ALG_HANDLE_HMAC_FLAG
	Local $tH = DllStructCreate("handle")
	Local $r = DllCall("bcrypt.dll", "long", "BCryptOpenAlgorithmProvider", "ptr", DllStructGetPtr($tH), "wstr", $sAlg, "ptr", 0, "ulong", $iFlags)
	If @error Or $r[0] <> 0 Then Return SetError(1, 0, 0)
	Return DllStructGetData($tH, 1)
EndFunc   ;==>__CE_OpenAlg

; One-shot digest of $vData with an open provider; keyed (HMAC) when $bKeyed.
Func __CE_HashCore($hAlg, $vData, $vKey, $bKeyed)
	Local $bData = Binary($vData), $iLen = BinaryLen($bData)
	Local $iBuf = $iLen
	If $iBuf < 1 Then $iBuf = 1
	Local $tIn = DllStructCreate("byte[" & $iBuf & "]")
	If $iLen > 0 Then DllStructSetData($tIn, 1, $bData)
	Local $tKey = 0, $pSecret = 0, $iSecret = 0
	If $bKeyed Then
		Local $iKeyLen = BinaryLen($vKey)
		If $iKeyLen < 1 Then $iKeyLen = 1
		$tKey = DllStructCreate("byte[" & $iKeyLen & "]")
		If BinaryLen($vKey) > 0 Then DllStructSetData($tKey, 1, $vKey)
		$pSecret = DllStructGetPtr($tKey)
		$iSecret = BinaryLen($vKey)
	EndIf
	Local $tHash = DllStructCreate("handle")
	Local $r = DllCall("bcrypt.dll", "long", "BCryptCreateHash", "handle", $hAlg, "ptr", DllStructGetPtr($tHash), "ptr", 0, "ulong", 0, "ptr", $pSecret, "ulong", $iSecret, "ulong", 0)
	If @error Or $r[0] <> 0 Then Return SetError(1, 0, Binary(""))
	Local $hHash = DllStructGetData($tHash, 1)
	$r = DllCall("bcrypt.dll", "long", "BCryptHashData", "handle", $hHash, "ptr", DllStructGetPtr($tIn), "ulong", $iLen, "ulong", 0)
	If @error Or $r[0] <> 0 Then
		DllCall("bcrypt.dll", "long", "BCryptDestroyHash", "handle", $hHash)
		Return SetError(1, 0, Binary(""))
	EndIf
	; digest size from the provider
	Local $tSz = DllStructCreate("ulong"), $tSzLen = DllStructCreate("ulong")
	$r = DllCall("bcrypt.dll", "long", "BCryptGetProperty", "handle", $hAlg, "wstr", "HashDigestLength", "ptr", DllStructGetPtr($tSz), "ulong", 4, "ptr", DllStructGetPtr($tSzLen), "ulong", 0)
	If @error Or $r[0] <> 0 Then
		DllCall("bcrypt.dll", "long", "BCryptDestroyHash", "handle", $hHash)
		Return SetError(1, 0, Binary(""))
	EndIf
	Local $iHash = DllStructGetData($tSz, 1)
	Local $tOut = DllStructCreate("byte[" & $iHash & "]")
	$r = DllCall("bcrypt.dll", "long", "BCryptFinishHash", "handle", $hHash, "ptr", DllStructGetPtr($tOut), "ulong", $iHash, "ulong", 0)
	DllCall("bcrypt.dll", "long", "BCryptDestroyHash", "handle", $hHash)
	If @error Or $r[0] <> 0 Then Return SetError(1, 0, Binary(""))
	Return DllStructGetData($tOut, 1)
EndFunc   ;==>__CE_HashCore

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Hash
; Description ...: Digest of any data (one shot), through CNG.
; Syntax ........: _CE_Hash($vData[, $sAlg = "SHA256"])
; Parameters ....: $vData - String or binary (may be empty).
;                  $sAlg  - "SHA256" (default), "SHA384", "SHA512" or "MD5" (checksums only).
; Return values .: Success: the digest (binary).
;                  Failure: Binary("") with @error = 1 (CNG) or 2 (unknown algorithm).
; Author ........: Kalilou Sagnon
; Remarks .......: MD5 and SHA1 are deliberately absent from the documented set: for
;                  security use SHA-256 or more.
; Related .......: _CE_HashHex, _CE_Hmac, _CE_HashFile
; ===============================================================================================================================
Func _CE_Hash($vData, $sAlg = "SHA256")
	Local $hAlg = __CE_OpenAlg($sAlg)
	If @error Then Return SetError(@error, @extended, Binary(""))
	Local $bOut = __CE_HashCore($hAlg, $vData, Binary(""), False)
	Local $iErr = @error, $iExt = @extended
	DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
	Return SetError($iErr, $iExt, $bOut)
EndFunc   ;==>_CE_Hash

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_HashHex
; Description ...: Same as _CE_Hash, returned as a lowercase hex string (for logs and ids).
; Syntax ........: _CE_HashHex($vData[, $sAlg = "SHA256"])
; Parameters ....: see _CE_Hash.
; Return values .: Success: the hex digest, e.g. "ba7816bf...".
;                  Failure: "" with @error from _CE_Hash.
; Author ........: Kalilou Sagnon
; Related .......: _CE_Hash
; ===============================================================================================================================
Func _CE_HashHex($vData, $sAlg = "SHA256")
	Local $b = _CE_Hash($vData, $sAlg)
	If @error Then Return SetError(@error, @extended, "")
	Return StringLower(StringReplace(Hex($b), "0x", ""))
EndFunc   ;==>_CE_HashHex

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Hmac
; Description ...: Keyed hash (HMAC) of the data, for MACs and PBKDF2.
; Syntax ........: _CE_Hmac($vKey, $vData[, $sAlg = "SHA256"])
; Parameters ....: $vKey  - The secret key (string or binary).
;                  $vData - The message.
;                  $sAlg  - Hash algorithm (see _CE_Hash).
; Return values .: Success: the MAC (binary).
;                  Failure: Binary("") with @error = 1 (CNG) or 2 (bad key).
; Author ........: Kalilou Sagnon
; Remarks .......: Compare two MACs with _CE_Equals, never with ==.
; Related .......: _CE_Equals, _CE_DeriveKey
; ===============================================================================================================================
Func _CE_Hmac($vKey, $vData, $sAlg = "SHA256")
	If BinaryLen($vKey) = 0 Then Return SetError(2, 0, Binary(""))
	Local $hAlg = __CE_OpenAlg($sAlg, True)
	If @error Then Return SetError(@error, @extended, Binary(""))
	Local $bOut = __CE_HashCore($hAlg, $vData, Binary($vKey), True)
	Local $iErr = @error, $iExt = @extended
	DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
	Return SetError($iErr, $iExt, $bOut)
EndFunc   ;==>_CE_Hmac

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_HashFile
; Description ...: Digest of a whole file, read in 1 MB chunks (constant memory,
;                  whatever the file size).
; Syntax ........: _CE_HashFile($sPath[, $sAlg = "SHA256"])
; Parameters ....: $sPath - The file.
;                  $sAlg  - Hash algorithm (see _CE_Hash).
; Return values .: Success: the digest (binary).
;                  Failure: Binary("") with @error = 1 (CNG) or 4 (cannot open the file).
; Author ........: Kalilou Sagnon
; Remarks .......: A 4 GB file costs the same memory as an empty one.
; Related .......: _CE_Hash
; ===============================================================================================================================
Func _CE_HashFile($sPath, $sAlg = "SHA256")
	Local $hFile = FileOpen($sPath, $FO_BINARY)
	If $hFile = -1 Then Return SetError(4, 0, Binary(""))
	Local $hAlg = __CE_OpenAlg($sAlg)
	If @error Then
		FileClose($hFile)
		Return SetError(@error, @extended, Binary(""))
	EndIf
	Local $tHash = DllStructCreate("handle")
	Local $r = DllCall("bcrypt.dll", "long", "BCryptCreateHash", "handle", $hAlg, "ptr", DllStructGetPtr($tHash), "ptr", 0, "ulong", 0, "ptr", 0, "ulong", 0, "ulong", 0)
	If @error Or $r[0] <> 0 Then
		FileClose($hFile)
		DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
		Return SetError(1, 0, Binary(""))
	EndIf
	Local $hHash = DllStructGetData($tHash, 1), $bOk = True
	While True
		Local $d = FileRead($hFile, 1048576)
		If @error Then ExitLoop
		If BinaryLen($d) = 0 Then ExitLoop
		Local $tBuf = DllStructCreate("byte[" & BinaryLen($d) & "]")
		DllStructSetData($tBuf, 1, $d)
		$r = DllCall("bcrypt.dll", "long", "BCryptHashData", "handle", $hHash, "ptr", DllStructGetPtr($tBuf), "ulong", BinaryLen($d), "ulong", 0)
		If @error Or $r[0] <> 0 Then
			$bOk = False
			ExitLoop
		EndIf
	WEnd
	FileClose($hFile)
	If Not $bOk Then
		DllCall("bcrypt.dll", "long", "BCryptDestroyHash", "handle", $hHash)
		DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
		Return SetError(1, 0, Binary(""))
	EndIf
	Local $tSz = DllStructCreate("ulong"), $tSzLen = DllStructCreate("ulong")
	$r = DllCall("bcrypt.dll", "long", "BCryptGetProperty", "handle", $hAlg, "wstr", "HashDigestLength", "ptr", DllStructGetPtr($tSz), "ulong", 4, "ptr", DllStructGetPtr($tSzLen), "ulong", 0)
	Local $iHash = DllStructGetData($tSz, 1)
	Local $tOut = DllStructCreate("byte[" & $iHash & "]")
	$r = DllCall("bcrypt.dll", "long", "BCryptFinishHash", "handle", $hHash, "ptr", DllStructGetPtr($tOut), "ulong", $iHash, "ulong", 0)
	Local $iStatus = $r[0]
	DllCall("bcrypt.dll", "long", "BCryptDestroyHash", "handle", $hHash)
	DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
	If $iStatus <> 0 Then Return SetError(1, $iStatus, Binary(""))
	Return DllStructGetData($tOut, 1)
EndFunc   ;==>_CE_HashFile

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_DeriveKey
; Description ...: Turns a password into a key with PBKDF2-HMAC-SHA256 (slow on purpose:
;                  the iteration count is the cost of a brute-force attempt).
; Syntax ........: _CE_DeriveKey($vPassword, $vSalt, $iIterations[, $iBytes = 32])
; Parameters ....: $vPassword  - The password (string or binary).
;                  $vSalt      - Random salt, 16 bytes recommended (never reuse one).
;                  $iIterations - Work factor, >= 1 (100 000+ for real use).
;                  $iBytes     - Key length (32 = AES-256).
; Return values .: Success: the derived key (binary of $iBytes).
;                  Failure: Binary("") with @error = 1 (CNG) or 2 (bad argument).
; Author ........: Kalilou Sagnon
; Remarks .......: Verified against an independent AutoIt PBKDF2 in Theoremes\T88_CryptEx.au3.
; Related .......: _CE_Hmac, _CE_Seal
; ===============================================================================================================================
Func _CE_DeriveKey($vPassword, $vSalt, $iIterations, $iBytes = 32)
	If $iIterations < 1 Or $iBytes < 1 Or BinaryLen($vSalt) = 0 Then Return SetError(2, 0, Binary(""))
	; the PRF of PBKDF2 is HMAC: the provider must be opened with the HMAC flag
	Local $hAlg = __CE_OpenAlg("SHA256", True)
	If @error Then Return SetError(@error, @extended, Binary(""))
	Local $bPass = Binary($vPassword), $iPass = BinaryLen($bPass)
	Local $iPassBuf = $iPass
	If $iPassBuf < 1 Then $iPassBuf = 1
	Local $tPass = DllStructCreate("byte[" & $iPassBuf & "]")
	If $iPass > 0 Then DllStructSetData($tPass, 1, $bPass)
	Local $bSalt = Binary($vSalt), $tSalt = DllStructCreate("byte[" & BinaryLen($bSalt) & "]")
	DllStructSetData($tSalt, 1, $bSalt)
	Local $tOut = DllStructCreate("byte[" & $iBytes & "]")
	Local $r = DllCall("bcrypt.dll", "long", "BCryptDeriveKeyPBKDF2", "handle", $hAlg, _
			"ptr", DllStructGetPtr($tPass), "ulong", $iPass, _
			"ptr", DllStructGetPtr($tSalt), "ulong", BinaryLen($bSalt), _
			"uint64", $iIterations, "ptr", DllStructGetPtr($tOut), "ulong", $iBytes, "ulong", 0)
	Local $iStatus = $r[0]
	DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
	If @error Or $iStatus <> 0 Then Return SetError(1, $iStatus, Binary(""))
	Return DllStructGetData($tOut, 1)
EndFunc   ;==>_CE_DeriveKey

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Encrypt
; Description ...: Authenticated encryption AES-GCM: confidentiality AND integrity.
; Syntax ........: _CE_Encrypt($vPlain, $vKey)
; Parameters ....: $vPlain - String or binary to encrypt (may be empty).
;                  $vKey   - Binary key of 16, 24 or 32 bytes (AES-128/192/256).
; Return values .: Success: nonce (12 bytes) & tag (16) & ciphertext.
;                  Failure: Binary("") with @error = 1 (DllCall/CNG) or 2 (bad key length).
; Author ........: Kalilou Sagnon
; Remarks .......: A fresh random nonce per call: the same plaintext never gives the
;                  same blob. The tag covers everything, so _CE_Decrypt rejects any
;                  modification.
; Related .......: _CE_Decrypt, _CE_Seal, _CE_Random
; ===============================================================================================================================
Func _CE_Encrypt($vPlain, $vKey)
	Local $bPlain = Binary($vPlain), $bKey = Binary($vKey)
	Local $iKeyLen = BinaryLen($bKey)
	If $iKeyLen <> 16 And $iKeyLen <> 24 And $iKeyLen <> 32 Then Return SetError(2, 0, Binary(""))
	Local $iLen = BinaryLen($bPlain)
	Local $tAlg = DllStructCreate("handle")
	Local $r = DllCall("bcrypt.dll", "long", "BCryptOpenAlgorithmProvider", "ptr", DllStructGetPtr($tAlg), "wstr", "AES", "ptr", 0, "ulong", 0)
	If @error Or $r[0] <> 0 Then Return SetError(1, 0, Binary(""))
	Local $hAlg = DllStructGetData($tAlg, 1)
	Local $sMode = "ChainingModeGCM"
	$r = DllCall("bcrypt.dll", "long", "BCryptSetProperty", "handle", $hAlg, "wstr", "ChainingMode", "wstr", $sMode, "ulong", (StringLen($sMode) + 1) * 2, "ulong", 0)
	If @error Or $r[0] <> 0 Then
		DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
		Return SetError(1, 0, Binary(""))
	EndIf
	Local $tKeyIn = DllStructCreate("byte[" & $iKeyLen & "]")
	DllStructSetData($tKeyIn, 1, $bKey)
	Local $tKey = DllStructCreate("handle")
	$r = DllCall("bcrypt.dll", "long", "BCryptGenerateSymmetricKey", "handle", $hAlg, "ptr", DllStructGetPtr($tKey), "ptr", 0, "ulong", 0, "ptr", DllStructGetPtr($tKeyIn), "ulong", $iKeyLen, "ulong", 0)
	If @error Or $r[0] <> 0 Then
		DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
		Return SetError(1, 0, Binary(""))
	EndIf
	Local $hKey = DllStructGetData($tKey, 1)
	Local $iNonce = 12
	Local $bNonce = _CE_Random($iNonce)
	Local $tNonce = DllStructCreate("byte[12]")
	DllStructSetData($tNonce, 1, $bNonce)
	Local $tTag = DllStructCreate("byte[16]")
	Local $tAuth = DllStructCreate("struct; ulong cbSize; ulong dwInfoVersion; ptr pbNonce; ulong cbNonce; ptr pbAuthData; ulong cbAuthData; ptr pbTag; ulong cbTag; ptr pbMacContext; ulong cbMacContext; ulong cbAAD; uint64 cbData; ulong dwFlags; endstruct")
	DllStructSetData($tAuth, "cbSize", DllStructGetSize($tAuth))
	DllStructSetData($tAuth, "dwInfoVersion", 1)
	DllStructSetData($tAuth, "pbNonce", DllStructGetPtr($tNonce))
	DllStructSetData($tAuth, "cbNonce", $iNonce)
	DllStructSetData($tAuth, "pbTag", DllStructGetPtr($tTag))
	DllStructSetData($tAuth, "cbTag", 16)
	Local $iBuf = $iLen
	If $iBuf < 1 Then $iBuf = 1
	Local $tIn = DllStructCreate("byte[" & $iBuf & "]")
	If $iLen > 0 Then DllStructSetData($tIn, 1, $bPlain)
	Local $tOut = DllStructCreate("byte[" & $iBuf & "]")
	Local $tOutLen = DllStructCreate("ulong")
	$r = DllCall("bcrypt.dll", "long", "BCryptEncrypt", "handle", $hKey, "ptr", DllStructGetPtr($tIn), "ulong", $iLen, _
			"ptr", DllStructGetPtr($tAuth), "ptr", DllStructGetPtr($tNonce), "ulong", $iNonce, _
			"ptr", DllStructGetPtr($tOut), "ulong", $iLen, "ptr", DllStructGetPtr($tOutLen), "ulong", 0)
	Local $iStatus = $r[0], $iOutLen = DllStructGetData($tOutLen, 1)
	DllCall("bcrypt.dll", "long", "BCryptDestroyKey", "handle", $hKey)
	DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
	If @error Then Return SetError(1, 0, Binary(""))
	If $iStatus <> 0 Then Return SetError(1, $iStatus, Binary(""))
	Local $bCipher = BinaryMid(DllStructGetData($tOut, 1), 1, $iOutLen)
	Return $bNonce & DllStructGetData($tTag, 1) & $bCipher
EndFunc   ;==>_CE_Encrypt

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Decrypt
; Description ...: Authenticated decryption of a blob from _CE_Encrypt. The tag is
;                  verified BEFORE anything is returned.
; Syntax ........: _CE_Decrypt($vBlob, $vKey, ByRef $vPlain)
; Parameters ....: $vBlob  - The blob (nonce & tag & ciphertext).
;                  $vKey   - The same key as the encryption.
;                  $vPlain - Receives the plaintext (binary) only on success.
; Return values .: Success: 1.
;                  Failure: 0 with @error = 3 (wrong key or modified blob),
;                  1 (DllCall/CNG) or 2 (bad key or blob length).
; Author ........: Kalilou Sagnon
; Remarks .......: $vPlain is set to Binary("") on every failure.
; Related .......: _CE_Encrypt
; ===============================================================================================================================
Func _CE_Decrypt($vBlob, $vKey, ByRef $vPlain)
	$vPlain = Binary("")
	Local $bBlob = Binary($vBlob), $bKey = Binary($vKey)
	Local $iKeyLen = BinaryLen($bKey), $iBlobLen = BinaryLen($bBlob)
	If $iKeyLen <> 16 And $iKeyLen <> 24 And $iKeyLen <> 32 Then Return SetError(2, 0, 0)
	If $iBlobLen < 28 Then Return SetError(2, 0, 0)
	Local $bNonce = BinaryMid($bBlob, 1, 12), $bTag = BinaryMid($bBlob, 13, 16)
	Local $bCipher = BinaryMid($bBlob, 29)
	Local $iLen = BinaryLen($bCipher)
	Local $tAlg = DllStructCreate("handle")
	Local $r = DllCall("bcrypt.dll", "long", "BCryptOpenAlgorithmProvider", "ptr", DllStructGetPtr($tAlg), "wstr", "AES", "ptr", 0, "ulong", 0)
	If @error Or $r[0] <> 0 Then Return SetError(1, 0, 0)
	Local $hAlg = DllStructGetData($tAlg, 1)
	Local $sMode = "ChainingModeGCM"
	$r = DllCall("bcrypt.dll", "long", "BCryptSetProperty", "handle", $hAlg, "wstr", "ChainingMode", "wstr", $sMode, "ulong", (StringLen($sMode) + 1) * 2, "ulong", 0)
	If @error Or $r[0] <> 0 Then
		DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
		Return SetError(1, 0, 0)
	EndIf
	Local $tKeyIn = DllStructCreate("byte[" & $iKeyLen & "]")
	DllStructSetData($tKeyIn, 1, $bKey)
	Local $tKey = DllStructCreate("handle")
	$r = DllCall("bcrypt.dll", "long", "BCryptGenerateSymmetricKey", "handle", $hAlg, "ptr", DllStructGetPtr($tKey), "ptr", 0, "ulong", 0, "ptr", DllStructGetPtr($tKeyIn), "ulong", $iKeyLen, "ulong", 0)
	If @error Or $r[0] <> 0 Then
		DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
		Return SetError(1, 0, 0)
	EndIf
	Local $hKey = DllStructGetData($tKey, 1)
	Local $iNonce = 12
	Local $tNonce = DllStructCreate("byte[12]")
	DllStructSetData($tNonce, 1, $bNonce)
	Local $tTag = DllStructCreate("byte[16]")
	DllStructSetData($tTag, 1, $bTag)
	Local $tAuth = DllStructCreate("struct; ulong cbSize; ulong dwInfoVersion; ptr pbNonce; ulong cbNonce; ptr pbAuthData; ulong cbAuthData; ptr pbTag; ulong cbTag; ptr pbMacContext; ulong cbMacContext; ulong cbAAD; uint64 cbData; ulong dwFlags; endstruct")
	DllStructSetData($tAuth, "cbSize", DllStructGetSize($tAuth))
	DllStructSetData($tAuth, "dwInfoVersion", 1)
	DllStructSetData($tAuth, "pbNonce", DllStructGetPtr($tNonce))
	DllStructSetData($tAuth, "cbNonce", $iNonce)
	DllStructSetData($tAuth, "pbTag", DllStructGetPtr($tTag))
	DllStructSetData($tAuth, "cbTag", 16)
	Local $iBuf = $iLen
	If $iBuf < 1 Then $iBuf = 1
	Local $tIn = DllStructCreate("byte[" & $iBuf & "]")
	If $iLen > 0 Then DllStructSetData($tIn, 1, $bCipher)
	Local $tOut = DllStructCreate("byte[" & $iBuf & "]")
	Local $tOutLen = DllStructCreate("ulong")
	$r = DllCall("bcrypt.dll", "long", "BCryptDecrypt", "handle", $hKey, "ptr", DllStructGetPtr($tIn), "ulong", $iLen, _
			"ptr", DllStructGetPtr($tAuth), "ptr", DllStructGetPtr($tNonce), "ulong", $iNonce, _
			"ptr", DllStructGetPtr($tOut), "ulong", $iLen, "ptr", DllStructGetPtr($tOutLen), "ulong", 0)
	Local $iStatus = $r[0], $iOutLen = DllStructGetData($tOutLen, 1)
	DllCall("bcrypt.dll", "long", "BCryptDestroyKey", "handle", $hKey)
	DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)
	If @error Then Return SetError(1, 0, 0)
	If $iStatus <> 0 Then Return SetError(3, $iStatus, 0)
	$vPlain = BinaryMid(DllStructGetData($tOut, 1), 1, $iOutLen)
	Return 1
EndFunc   ;==>_CE_Decrypt

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Seal
; Description ...: The recommended one-call encryption: random salt, PBKDF2 from the
;                  password, AES-GCM, all in a self-describing blob.
; Syntax ........: _CE_Seal($vData, $vPassword[, $iIterations = 120000])
; Parameters ....: $vData      - String or binary to protect.
;                  $vPassword  - The password.
;                  $iIterations - PBKDF2 work factor.
; Return values .: Success: the blob "CE1" & salt(16) & iterations(4) & nonce(12) & tag(16) & ciphertext.
;                  Failure: Binary("") with @error from _CE_Random, _CE_DeriveKey or _CE_Encrypt.
; Author ........: Kalilou Sagnon
; Remarks .......: Two seals of the same data differ (salt and nonce are fresh).
;                  Open it with _CE_Open, never parse it by hand.
; Related .......: _CE_Open, _CE_SealFile, _CE_DeriveKey
; ===============================================================================================================================
Func _CE_Seal($vData, $vPassword, $iIterations = $CE_SEAL_ITERATIONS)
	If $iIterations < 1 Then $iIterations = $CE_SEAL_ITERATIONS
	Local $bSalt = _CE_Random(16)
	If @error Then Return SetError(@error, @extended, Binary(""))
	Local $bKey = _CE_DeriveKey($vPassword, $bSalt, $iIterations)
	If @error Then Return SetError(@error, @extended, Binary(""))
	Local $bEnc = _CE_Encrypt($vData, $bKey)
	If @error Then Return SetError(@error, @extended, Binary(""))
	Return Binary("CE1") & $bSalt & __CE_Int4($iIterations) & $bEnc
EndFunc   ;==>_CE_Seal

; 4 bytes little endian (a number concatenated to binary would become its ASCII digits)
Func __CE_Int4($i)
	Local $t = DllStructCreate("byte[4]")
	DllStructSetData($t, 1, BitAND($i, 0xFF), 1)
	DllStructSetData($t, 1, BitAND(BitShift($i, 8), 0xFF), 2)
	DllStructSetData($t, 1, BitAND(BitShift($i, 16), 0xFF), 3)
	DllStructSetData($t, 1, BitAND(BitShift($i, 24), 0xFF), 4)
	Return DllStructGetData($t, 1)
EndFunc   ;==>__CE_Int4

Func __CE_ToInt4($b)
	Local $t = DllStructCreate("byte[4]")
	DllStructSetData($t, 1, $b)
	Return DllStructGetData($t, 1, 1) + DllStructGetData($t, 1, 2) * 256 + DllStructGetData($t, 1, 3) * 65536 + DllStructGetData($t, 1, 4) * 16777216
EndFunc   ;==>__CE_ToInt4

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_Open
; Description ...: Decrypts a blob from _CE_Seal after checking its header and its tag.
; Syntax ........: _CE_Open($vBlob, $vPassword, ByRef $vData)
; Parameters ....: $vBlob     - The sealed blob.
;                  $vPassword - The password.
;                  $vData     - Receives the plaintext only on success.
; Return values .: Success: 1.
;                  Failure: 0 with @error = 3 (wrong password or modified blob),
;                  4 (too short), 5 (bad magic) or 1 (CNG).
; Author ........: Kalilou Sagnon
; Remarks .......: A wrong password and a corrupted blob give the same error (3):
;                  the tag cannot tell them apart, and that is the point.
; Related .......: _CE_Seal
; ===============================================================================================================================
Func _CE_Open($vBlob, $vPassword, ByRef $vData)
	$vData = Binary("")
	Local $b = Binary($vBlob)
	If BinaryLen($b) < 3 + 16 + 4 + 28 Then Return SetError(4, 0, 0)
	If BinaryMid($b, 1, 3) <> Binary("CE1") Then Return SetError(5, 0, 0)
	Local $bSalt = BinaryMid($b, 4, 16)
	Local $iIter = __CE_ToInt4(BinaryMid($b, 20, 4))
	If $iIter < 1 Then Return SetError(5, 0, 0)
	Local $bKey = _CE_DeriveKey($vPassword, $bSalt, $iIter)
	If @error Then Return SetError(@error, @extended, 0)
	Local $vPlain
	If Not _CE_Decrypt(BinaryMid($b, 24), $bKey, $vPlain) Then Return SetError(3, @extended, 0)
	$vData = $vPlain
	Return 1
EndFunc   ;==>_CE_Open

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_SealFile
; Description ...: Encrypts a whole file into a sealed file.
; Syntax ........: _CE_SealFile($sIn, $sOut, $vPassword)
; Parameters ....: $sIn  - The source file.
;                  $sOut - The destination (overwritten).
;                  $vPassword - The password.
; Return values .: Success: the number of bytes written.
;                  Failure: 0 with @error = 4 (file) or from _CE_Seal.
; Author ........: Kalilou Sagnon
; Remarks .......: The file is read in memory (AES-GCM one-shot): intended for
;                  documents and saves, not for multi-gigabyte media.
; Related .......: _CE_OpenFile
; ===============================================================================================================================
Func _CE_SealFile($sIn, $sOut, $vPassword)
	Local $hIn = FileOpen($sIn, $FO_BINARY)
	If $hIn = -1 Then Return SetError(4, 0, 0)
	Local $d = FileRead($hIn)
	FileClose($hIn)
	Local $bSealed = _CE_Seal($d, $vPassword)
	If @error Then Return SetError(@error, @extended, 0)
	Local $hOut = FileOpen($sOut, $FO_OVERWRITE + $FO_BINARY)
	If $hOut = -1 Then Return SetError(4, 0, 0)
	Local $w = FileWrite($hOut, $bSealed)
	FileClose($hOut)
	If Not $w Then Return SetError(4, 0, 0)
	Return BinaryLen($bSealed)
EndFunc   ;==>_CE_SealFile

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_OpenFile
; Description ...: Decrypts a sealed file into a plain file.
; Syntax ........: _CE_OpenFile($sIn, $sOut, $vPassword)
; Parameters ....: $sIn  - The sealed file.
;                  $sOut - The destination (written only on success).
;                  $vPassword - The password.
; Return values .: Success: the number of bytes written.
;                  Failure: 0 with @error = 4 (file) or from _CE_Open (3 = wrong password).
; Author ........: Kalilou Sagnon
; Remarks .......: A wrong password never creates the destination.
; Related .......: _CE_SealFile
; ===============================================================================================================================
Func _CE_OpenFile($sIn, $sOut, $vPassword)
	Local $hIn = FileOpen($sIn, $FO_BINARY)
	If $hIn = -1 Then Return SetError(4, 0, 0)
	Local $d = FileRead($hIn)
	FileClose($hIn)
	Local $vPlain
	If Not _CE_Open($d, $vPassword, $vPlain) Then Return SetError(@error, @extended, 0)
	Local $hOut = FileOpen($sOut, $FO_OVERWRITE + $FO_BINARY)
	If $hOut = -1 Then Return SetError(4, 0, 0)
	Local $w = FileWrite($hOut, $vPlain)
	FileClose($hOut)
	If Not $w Then Return SetError(4, 0, 0)
	Return BinaryLen($vPlain)
EndFunc   ;==>_CE_OpenFile

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_ProtectData
; Description ...: Encrypts data with DPAPI (crypt32): the key is managed by Windows
;                  and tied to the current user account - nothing to remember.
; Syntax ........: _CE_ProtectData($vData)
; Parameters ....: $vData - String or binary.
; Return values .: Success: the protected blob (binary).
;                  Failure: Binary("") with @error = 1 (DllCall) or 2 (Win32 error in @extended).
; Author ........: Kalilou Sagnon
; Remarks .......: Only the same user on the same machine can unprotect it (ideal for
;                  stored credentials); for portable data use _CE_Seal.
; Related .......: _CE_UnprotectData, _CE_Seal
; ===============================================================================================================================
Func _CE_ProtectData($vData)
	Local $b = Binary($vData), $iLen = BinaryLen($b)
	Local $iBuf = $iLen
	If $iBuf < 1 Then $iBuf = 1
	Local $tBuf = DllStructCreate("byte[" & $iBuf & "]")
	If $iLen > 0 Then DllStructSetData($tBuf, 1, $b)
	Local $tIn = DllStructCreate("dword cbData; ptr pbData")
	DllStructSetData($tIn, "cbData", $iLen)
	DllStructSetData($tIn, "pbData", DllStructGetPtr($tBuf))
	Local $tOut = DllStructCreate("dword cbData; ptr pbData")
	Local $r = DllCall("crypt32.dll", "bool", "CryptProtectData", "ptr", DllStructGetPtr($tIn), "wstr", "", "ptr", 0, "ptr", 0, "ptr", 0, "dword", 0, "ptr", DllStructGetPtr($tOut))
	If @error Then Return SetError(1, @error, Binary(""))
	If Not $r[0] Then Return SetError(2, __CE_LastError(), Binary(""))
	Local $iOut = DllStructGetData($tOut, "cbData"), $pOut = DllStructGetData($tOut, "pbData")
	Local $bOut = DllStructGetData(DllStructCreate("byte[" & $iOut & "]", $pOut), 1)
	DllCall("kernel32.dll", "ptr", "LocalFree", "ptr", $pOut)
	Return $bOut
EndFunc   ;==>_CE_ProtectData

; #FUNCTION# ====================================================================================================================
; Name ..........: _CE_UnprotectData
; Description ...: Reverses _CE_ProtectData for the same user on the same machine.
; Syntax ........: _CE_UnprotectData($vBlob, ByRef $vData)
; Parameters ....: $vBlob - The protected blob.
;                  $vData - Receives the plaintext (binary) on success.
; Return values .: Success: 1.
;                  Failure: 0 with @error = 1 (DllCall) or 2 (Win32 error in @extended;
;                  the blob belongs to another user or is corrupted).
; Author ........: Kalilou Sagnon
; Related .......: _CE_ProtectData
; ===============================================================================================================================
Func _CE_UnprotectData($vBlob, ByRef $vData)
	$vData = Binary("")
	Local $b = Binary($vBlob), $iLen = BinaryLen($b)
	If $iLen = 0 Then Return SetError(2, 0, 0)
	Local $tBuf = DllStructCreate("byte[" & $iLen & "]")
	DllStructSetData($tBuf, 1, $b)
	Local $tIn = DllStructCreate("dword cbData; ptr pbData")
	DllStructSetData($tIn, "cbData", $iLen)
	DllStructSetData($tIn, "pbData", DllStructGetPtr($tBuf))
	Local $tOut = DllStructCreate("dword cbData; ptr pbData")
	Local $r = DllCall("crypt32.dll", "bool", "CryptUnprotectData", "ptr", DllStructGetPtr($tIn), "ptr", 0, "ptr", 0, "ptr", 0, "ptr", 0, "dword", 0, "ptr", DllStructGetPtr($tOut))
	If @error Then Return SetError(1, @error, 0)
	If Not $r[0] Then Return SetError(2, __CE_LastError(), 0)
	Local $iOut = DllStructGetData($tOut, "cbData"), $pOut = DllStructGetData($tOut, "pbData")
	$vData = DllStructGetData(DllStructCreate("byte[" & $iOut & "]", $pOut), 1)
	DllCall("kernel32.dll", "ptr", "LocalFree", "ptr", $pOut)
	Return 1
EndFunc   ;==>_CE_UnprotectData

Func __CE_LastError()
	Local $r = DllCall("kernel32.dll", "dword", "GetLastError")
	Return $r[0]
EndFunc   ;==>__CE_LastError

