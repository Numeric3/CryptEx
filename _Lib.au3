#Region ; _Lib : mini harnais de test partage par les demos du dossier Theoremes.
;
; Chaque demo commence par T_Init("Txx_Nom"), enregistre ses verifications
; avec T_Check(...), puis termine par T_Close() : un log Txx_Nom.log est ecrit
; et le code de sortie vaut 0 si toutes les verifications passent, 1 sinon.
#EndRegion

#include-once

Global $__T_Pass = 0, $__T_Fail = 0, $__T_Log = 0

Func T_Init($sName)
	$__T_Pass = 0
	$__T_Fail = 0
	$__T_Log = FileOpen(@ScriptDir & "\" & $sName & ".log", 2)
	T_Log("== " & $sName & " - " & (@AutoItX64 ? "x64" : "x86") & " - AutoIt " & @AutoItVersion)
EndFunc   ;==>T_Init

Func T_Log($sLine)
	If $__T_Log Then FileWriteLine($__T_Log, $sLine)
EndFunc   ;==>T_Log

; --- generateur deterministe ----------------------------------------------------
; Random(min, max, graine) d'AutoIt n'est PAS reproductible sur ce build (la
; graine est ignoree, chaque processus repart de l'horloge) : on utilise un
; xorshift32 dont l'etat est explicite.
Global $__T_RngState = 2463534242

Func T_Seed($iSeed)
	$__T_RngState = BitXOR($iSeed, 0x9E3779B9)
	If $__T_RngState = 0 Then $__T_RngState = 1
EndFunc   ;==>T_Seed

; les operations binaires d'AutoIt renvoient des entiers 32 bits signes :
; on normalise dans [0, 2^32) apres chaque etape.
Func __Norm32($x)
	If $x < 0 Then $x += 2 ^ 32
	Return $x
EndFunc   ;==>__Norm32

Func T_RngNext()
	Local $x = $__T_RngState
	$x = __Norm32(BitXOR($x, BitShift($x, -13)))
	$x = __Norm32(BitXOR($x, BitShift($x, 17)))
	$x = __Norm32(BitXOR($x, BitShift($x, -5)))
	$__T_RngState = $x
	Return $x
EndFunc   ;==>T_RngNext

; flottant dans [0, 1)
Func T_RngFloat()
	Return T_RngNext() / 2 ^ 32
EndFunc   ;==>T_RngFloat

; flottant dans [$fMin, $fMax)
Func T_RngRange($fMin, $fMax)
	Return $fMin + T_RngFloat() * ($fMax - $fMin)
EndFunc   ;==>T_RngRange

; Entier aleatoire dans [$iMin, $iMax] inclus.
Func T_RandInt($iMin, $iMax)
	If $iMax <= $iMin Then Return $iMin
	Return $iMin + Mod(T_RngNext(), $iMax - $iMin + 1)
EndFunc   ;==>T_RandInt

Func T_Check($bOk, $sWhat)
	If $bOk Then
		$__T_Pass += 1
		T_Log("PASS  " & $sWhat)
	Else
		$__T_Fail += 1
		T_Log("FAIL  " & $sWhat)
	EndIf
EndFunc   ;==>T_Check

Func T_Close()
	T_Log("")
	T_Log($__T_Pass & " passed, " & $__T_Fail & " failed")
	If $__T_Log Then FileClose($__T_Log)
	Local $iCode = 1
	If $__T_Fail = 0 Then $iCode = 0
	Exit $iCode
EndFunc   ;==>T_Close
