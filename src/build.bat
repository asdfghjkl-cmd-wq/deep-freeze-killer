@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
cl /nologo /MT /O2 df_byovd_dump.c /Fe:df_byovd_dump.exe advapi32.lib > build.log 2>&1
if errorlevel 1 (type build.log & exit /b 1)
dir df_byovd_dump.exe
