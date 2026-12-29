@echo off
rem Cai ban .exe (trong goi file nay ten la install.bat). Chuot phai, chon Run as administrator.
net session >nul 2>&1
if errorlevel 1 goto need_admin
set "DEST=%ProgramFiles%\MiniAntivirus"
sc stop MiniAntivirusService >nul 2>&1
taskkill /f /im MiniAntivirus.exe >nul 2>&1
timeout /t 3 /nobreak >nul
if /i "%~dp0"=="%DEST%\" goto copied
xcopy "%~dp0*" "%DEST%\" /e /i /y /q >nul
if errorlevel 1 goto failed
:copied
cd /d "%DEST%"

rem 1) Dich vu nen
sc query MiniAntivirusService >nul 2>&1
if errorlevel 1 (.\MiniAVService.exe --startup auto install) else (.\MiniAVService.exe --startup auto update)
sc failure MiniAntivirusService reset= 86400 actions= restart/5000/restart/10000/restart/60000 >nul
sc failureflag MiniAntivirusService 1 >nul
.\MiniAVService.exe start

rem 2) App giao dien (MiniAV_UI): tu mo khi dang nhap
schtasks /Create /F /TN MiniAntivirusGuard /TR "\"%DEST%\MiniAntivirus.exe\" --tray" /SC ONLOGON /RL HIGHEST
powershell -NoProfile -Command "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero); Set-ScheduledTask -TaskName MiniAntivirusGuard -Settings $s" >nul
schtasks /Run /TN MiniAntivirusGuard >nul

sc query MiniAntivirusService
pause
exit /b 0

:need_admin
echo Hay chuot phai file nay va chon "Run as administrator".
pause
exit /b 1

:failed
echo Cai dat that bai, xem loi o tren.
pause
exit /b 1
