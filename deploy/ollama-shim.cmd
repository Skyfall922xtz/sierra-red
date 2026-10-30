@echo off
REM Ollama launcher shim — pins the model store to E: regardless of the shell.
REM
REM Install: copy to %USERPROFILE%\bin\ollama.cmd and put that directory first
REM on the user PATH. It then shadows ollama.exe for cmd and PowerShell, so any
REM `ollama ...` invocation gets the correct OLLAMA_MODELS without the caller
REM doing anything.
REM
REM Why this exists: C:\Users\asus\.ollama is a junction to E:\ollama, and
REM ollama 0.40.4 cannot read manifests through that reparse point. It logs
REM   bad manifest ... The system cannot find the path specified
REM for every model, /api/tags returns an empty list, and `ollama list` prints
REM only a header — while the files are intact. Pointing OLLAMA_MODELS at the
REM real path fixes it; the user-scope registry value covers new shells, this
REM covers shells that were already open.
REM
REM The `==""` test (not `if not defined`) is deliberate: `set OLLAMA_MODELS=`
REM with a trailing space assigns a single space rather than clearing the
REM variable, which sends ollama hunting for a directory named " ".
REM
REM Delete this file or drop the directory from PATH to remove the shim.

if "%OLLAMA_MODELS%"=="" set "OLLAMA_MODELS=E:\ollama\models"
if "%OLLAMA_MODELS%"==" " set "OLLAMA_MODELS=E:\ollama\models"

"C:\Users\asus\AppData\Local\Programs\Ollama\ollama.exe" %*
exit /b %ERRORLEVEL%
