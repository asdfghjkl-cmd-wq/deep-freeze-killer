@echo off
cd /d C:\byovd
C:\byovd\df_byovd_final2.exe > C:\byovd\out_final2.txt 2>&1
echo exit=%errorlevel%>> C:\byovd\out_final2.txt
