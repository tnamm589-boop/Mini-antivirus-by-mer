@echo off
rem Cai Mini Antivirus (Ban dong goi EXE): Chuot phai, chon Run as administrator.
net session >nul 2>&1
if errorlevel 1 goto need_admin

set "DEST=%ProgramFiles%\MiniAntivirus"

sc stop MiniAntivirusService >nul 2>&1
taskkill /F /IM MiniAntivirus.exe >nul 2>&1
timeout /t 3 /nobreak >nul

if not exist "%DEST%" mkdir "%DEST%"
if /i "%~dp0"=="%DEST%\" goto copied
xcopy /E /I /Y "%~dp0*" "%DEST%\" >nul
if errorlevel 1 goto failed

:copied
cd /d "%DEST%"

rem 1) Dich vu nen: chay tu luc khoi dong, quyen SYSTEM
sc query MiniAntivirusService >nul 2>&1
if errorlevel 1 (
    "%DEST%\MiniAVService.exe" --startup auto install
) else (
    "%DEST%\MiniAVService.exe" --startup auto update
)
sc failure MiniAntivirusService reset= 86400 actions= restart/5000/restart/10000/restart/60000 >nul
sc failureflag MiniAntivirusService 1 >nul
"%DEST%\MiniAVService.exe" start

rem 2) App giao dien: mo khi dang nhap
schtasks /Create /F /TN MiniAntivirusGuard /TR "\"%DEST%\MiniAntivirus.exe\" --tray" /SC ONLOGON /RL HIGHEST
powershell -NoProfile -Command "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero); Set-ScheduledTask -TaskName MiniAntivirusGuard -Settings $s" >nul
schtasks /Run /TN MiniAntivirusGuard >nul

sc query MiniAntivirusService
echo Cai dat thanh cong!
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
