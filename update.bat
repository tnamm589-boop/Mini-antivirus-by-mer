@echo off
rem Cap nhat Mini Antivirus: tat ban cu TRUOC khi chay bo cai moi.
rem De file nay canh MiniAntivirus_Setup.exe, chuot phai, chon Run as administrator.
net session >nul 2>&1
if errorlevel 1 (echo Hay chon "Run as administrator". & pause & exit /b 1)
schtasks /End /TN MiniAntivirusGuard >nul 2>&1
taskkill /F /IM MiniAntivirus.exe >nul 2>&1
sc stop MiniAntivirusService >nul 2>&1
timeout /t 5 /nobreak >nul
start "" "%~dp0MiniAntivirus_Setup.exe"
