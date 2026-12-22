#Region ; T88 - self-test of CryptEx.au3 (CNG: hash, HMAC, PBKDF2, AES-GCM, seal, DPAPI).
;
; Each primitive is checked against a KNOWN answer or an INDEPENDENT AutoIt
#Region ; implementation (manual HMAC and PBKDF2 built from _CE_Hash), the AEAD
; against tampering, and the sealed blob format against a wrong password and
; corruption. DPAPI is checked by a round trip.
#EndRegion

#include "_Lib.au3"
#include "CryptEx.au3"

T_Init("T88_CryptEx")
T_Seed(88)

; --- 1. SHA-256 : vecteurs connus ---------------------------------------------------------------
Local $sHexAbc = _CE_HashHex("abc")
T_Log("SHA-256('abc') = " & $sHexAbc)
T_Check($sHexAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256('abc') = vecteur NIST")
T_Check(_CE_HashHex("") = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256('') = vecteur NIST")
T_Check(BinaryLen(_CE_Hash("abc")) = 32, "SHA-256 fait 32 octets")
T_Check(BinaryLen(_CE_Hash("abc", "SHA512")) = 64, "SHA-512 fait 64 octets")
T_Check(_CE_Hash("a") <> _CE_Hash("b"), "deux entrees, deux hashs")

; --- 2. HMAC recoupe avec une implementation manuelle -------------------------------------------
; HMAC(K, m) = H((K xor opad) || H((K xor ipad) || m))
Func RefHmac($vKey, $vData)
	Local $k = Binary($vKey)
	If BinaryLen($k) > 64 Then $k = _CE_Hash($k)
	Local $tK = DllStructCreate("byte[64]")
	DllStructSetData($tK, 1, $k)
	Local $iPad = DllStructCreate("byte[64]"), $oPad = DllStructCreate("byte[64]")
	For $i = 1 To 64
		Local $b = DllStructGetData($tK, 1, $i)
		DllStructSetData($iPad, 1, BitXOR($b, 0x36), $i)
		DllStructSetData($oPad, 1, BitXOR($b, 0x5C), $i)
	Next
	Local $inner = _CE_Hash(DllStructGetData($iPad, 1) & Binary($vData))
	Return _CE_Hash(DllStructGetData($oPad, 1) & $inner)
EndFunc   ;==>RefHmac

Local $iHmacOk = 0
For $t = 1 To 30
	Local $iKeyLen = T_RandInt(1, 40), $iMsgLen = T_RandInt(0, 100)
	Local $tKey = DllStructCreate("byte[" & $iKeyLen & "]")
	Local $tMsg = DllStructCreate("byte[" & ($iMsgLen > 0 ? $iMsgLen : 1) & "]")
	For $i = 1 To $iKeyLen
		DllStructSetData($tKey, 1, T_RandInt(0, 255), $i)
	Next
	For $i = 1 To $iMsgLen
		DllStructSetData($tMsg, 1, T_RandInt(0, 255), $i)
	Next
	Local $bKey = DllStructGetData($tKey, 1), $bMsg = BinaryMid(DllStructGetData($tMsg, 1), 1, $iMsgLen)
	If _CE_Hmac($bKey, $bMsg) = RefHmac($bKey, $bMsg) Then $iHmacOk += 1
Next
T_Check($iHmacOk = 30, "HMAC-SHA256 = implementation manuelle sur 30 couples aleatoires (" & $iHmacOk & "/30)")

; --- 3. PBKDF2 recoupe avec une implementation manuelle -------------------------------------------
Func XorBin($a, $b)
	Local $n = BinaryLen($a), $tA = DllStructCreate("byte[" & $n & "]"), $tB = DllStructCreate("byte[" & $n & "]")
	DllStructSetData($tA, 1, $a)
	DllStructSetData($tB, 1, $b)
	Local $tO = DllStructCreate("byte[" & $n & "]")
	For $i = 1 To $n
		DllStructSetData($tO, 1, BitXOR(DllStructGetData($tA, 1, $i), DllStructGetData($tB, 1, $i)), $i)
	Next
	Return DllStructGetData($tO, 1)
EndFunc   ;==>XorBin

Func RefPbkdf2($vPass, $vSalt, $iIter, $iBytes)
	; un seul bloc (dkLen <= 32) : T = U1 xor U2 xor ... xor Uc
	Local $tBlock = DllStructCreate("byte[4]")
	DllStructSetData($tBlock, 1, 1, 4) ; INT(1) en gros-boutiste
	Local $u = RefHmac($vPass, Binary($vSalt) & DllStructGetData($tBlock, 1))
	Local $t = $u
	For $i = 2 To $iIter
		$u = RefHmac($vPass, $u)
		$t = XorBin($t, $u)
	Next
	Return BinaryMid($t, 1, $iBytes)
EndFunc   ;==>RefPbkdf2

Local $iPbkOk = 0, $aPbChecks[3][3] = [[ "motdepasse", 20, 32], [ "autre", 50, 16], [ "", 10, 32]]
For $c = 0 To 2
	Local $sPass = $aPbChecks[$c][0], $iIt = $aPbChecks[$c][1], $iB = $aPbChecks[$c][2]
	Local $bSalt = _CE_Random(16)
	If _CE_DeriveKey($sPass, $bSalt, $iIt, $iB) = RefPbkdf2($sPass, $bSalt, $iIt, $iB) Then $iPbkOk += 1
Next
T_Check($iPbkOk = 3, "PBKDF2-HMAC-SHA256 = implementation manuelle (3 parametrages) (" & $iPbkOk & "/3)")
T_Check(_CE_DeriveKey("x", "sel", 1000) <> _CE_DeriveKey("x", "sel2", 1000), "un sel different change la cle")
T_Check(_CE_DeriveKey("x", "sel", 1000) = _CE_DeriveKey("x", "sel", 1000), "deterministe")

; --- 4. hash de fichier en flux = hash du contenu -----------------------------------------------
Local $sFile = @ScriptDir & "\t88_data.bin"
Local $hF = FileOpen($sFile, 2 + 16)
Local $tBig = DllStructCreate("byte[200000]")
For $i = 1 To 200000
	DllStructSetData($tBig, 1, T_RandInt(0, 255), $i)
Next
Local $bContent = DllStructGetData($tBig, 1)
FileWrite($hF, $bContent)
FileClose($hF)
T_Check(_CE_HashFile($sFile) = _CE_Hash($bContent), "HashFile (par blocs) = Hash du contenu")
FileDelete($sFile)

; --- 5. AES-GCM : aller-retour, alteration, mauvaise cle -------------------------------------
Local $iGcmOk = 0
For $t = 1 To 12
	Local $iKeyLen = 16 + 8 * (T_RandInt(0, 2))
	Local $bKey = _CE_Random($iKeyLen)
	Local $tM = DllStructCreate("byte[" & ($t * 50) & "]")
	For $i = 1 To $t * 50
		DllStructSetData($tM, 1, T_RandInt(0, 255), $i)
	Next
	Local $bMsg = DllStructGetData($tM, 1)
	Local $bBlob = _CE_Encrypt($bMsg, $bKey)
	Local $vPlain
	If _CE_Decrypt($bBlob, $bKey, $vPlain) Then
		If $vPlain == $bMsg Then $iGcmOk += 1
	EndIf
Next
T_Check($iGcmOk = 12, "12 aller-retours AES-GCM (cles 16/24/32 octets) (" & $iGcmOk & ")")

Local $bKey = _CE_Random(32), $bBlob = _CE_Encrypt("message secret", $bKey)
Local $vPlain
T_Check($bBlob <> _CE_Encrypt("message secret", $bKey), "nonce neuf : deux chiffres differents")
Local $iTamperOk = 0, $aPos[3] = [29, 5, 1]
For $k = 0 To 2
	Local $tB = DllStructCreate("byte[" & BinaryLen($bBlob) & "]")
	DllStructSetData($tB, 1, $bBlob)
	Local $iByte = DllStructGetData($tB, 1, $aPos[$k])
	DllStructSetData($tB, 1, BitXOR($iByte, 1), $aPos[$k])
	Local $vT
	If _CE_Decrypt(DllStructGetData($tB, 1), $bKey, $vT) = 0 And BinaryLen($vT) = 0 Then $iTamperOk += 1
Next
T_Check($iTamperOk = 3, "un bit change (chiffre, tag ou nonce) est detecte (3/3)")
Local $vWrong
T_Check(_CE_Decrypt($bBlob, _CE_Random(32), $vWrong) = 0 And BinaryLen($vWrong) = 0, "mauvaise cle : rejet sans clair")

; --- 6. scelle / ouvre ----------------------------------------------------------------------------
Local $bSealed = _CE_Seal("secret de sauvegarde", "mot de passe")
Local $vOut
T_Check(_CE_Open($bSealed, "mot de passe", $vOut), "CE_Open sur un blob scelle")
T_Check(BinaryToString($vOut) = "secret de sauvegarde", "contenu restaure")
T_Check($bSealed <> _CE_Seal("secret de sauvegarde", "mot de passe"), "deux scelles differents (sel + nonce)")
Local $vBad
Local $iOpen = _CE_Open($bSealed, "mauvais", $vBad)
Local $iOpenErr = @error
T_Check($iOpen = 0 And $iOpenErr = 3, "mauvais mot de passe : @error = 3 (authentification)")
Local $iShort = _CE_Open(BinaryMid($bSealed, 1, 20), "mot de passe", $vBad)
T_Check($iShort = 0 And @error = 4, "blob tronque : @error = 4")
Local $iMagic = _CE_Open(Binary("XXX") & BinaryMid($bSealed, 4), "mot de passe", $vBad)
T_Check($iMagic = 0 And @error = 5, "mauvais magic : @error = 5")

; --- 7. scelle de fichier -------------------------------------------------------------------------
Local $sIn = @ScriptDir & "\t88_in.txt", $sOut = @ScriptDir & "\t88_out.enc", $sBack = @ScriptDir & "\t88_back.txt"
Local $hI = FileOpen($sIn, 2)
FileWrite($hI, "ligne 1" & @CRLF & "ligne 2 avec tab" & @TAB & "et fin" & @CRLF)
FileClose($hI)
T_Check(_CE_SealFile($sIn, $sOut, "pwd") > 0, "SealFile ecrit le fichier scelle")
T_Check(FileRead($sOut) <> FileRead($sIn), "le contenu n'est pas en clair")
T_Check(_CE_OpenFile($sOut, $sBack, "pwd") = FileGetSize($sIn), "OpenFile restaure la taille")
T_Check(FileRead($sBack) == FileRead($sIn), "contenu restaure a l'identique")
FileDelete($sBack)
Local $iWrong = _CE_OpenFile($sOut, $sBack, "mauvais")
T_Check($iWrong = 0 And Not FileExists($sBack), "mauvais mot de passe : pas de fichier de sortie cree")
FileDelete($sIn)
FileDelete($sOut)

; --- 8. DPAPI : aller-retour ----------------------------------------------------------------------
Local $bProt = _CE_ProtectData("un secret lie a la session")
Local $vUnp
T_Check(_CE_UnprotectData($bProt, $vUnp), "DPAPI : deprotection")
T_Check(BinaryToString($vUnp) = "un secret lie a la session", "DPAPI : contenu restaure")
Local $iBad = _CE_UnprotectData(Binary("garbage"), $vUnp)
T_Check($iBad = 0, "DPAPI : blob corrompu rejete")

; --- 9. utilitaires --------------------------------------------------------------------------------
T_Check(_CE_Equals("abc", "abc"), "Equals : identiques")
T_Check(Not _CE_Equals("abc", "abd"), "Equals : differents")
T_Check(Not _CE_Equals("abc", "abcd"), "Equals : longueurs differentes")
Local $r1 = _CE_Random(16), $r2 = _CE_Random(16)
T_Check(BinaryLen($r1) = 16 And $r1 <> $r2, "Random : taille demandee, deux tirages differents")

T_Close()
