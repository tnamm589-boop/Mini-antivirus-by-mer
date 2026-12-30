@echo off
rem Cai Mini Antivirus: dang ky ca dich vu nen lan app giao dien. Chuot phai, chon Run as administrator.
net session >nul 2>&1
if errorlevel 1 goto need_admin
set "DEST=%ProgramFiles%\MiniAntivirus"
for /f "delims=" %%i in ('python -c "import sys;print(sys.prefix)"') do set "PY=%%i"
echo %PY%| findstr /b /i /c:"%ProgramFiles%" >nul
if errorlevel 1 goto bad_python
python -m pip install psutil watchdog pefile capstone pystray pillow pywin32
if errorlevel 1 goto failed
python "%PY%\Scripts\pywin32_postinstall.py" -install >nul
sc stop MiniAntivirusService >nul 2>&1
timeout /t 3 /nobreak >nul
if not exist "%DEST%" mkdir "%DEST%"
if /i "%~dp0"=="%DEST%\" goto copied
copy /y "%~dp0*.py" "%DEST%\" >nul
if errorlevel 1 goto failed
:copied
cd /d "%DEST%"

rem 1) Dich vu nen: chay tu luc khoi dong, quyen SYSTEM
sc query MiniAntivirusService >nul 2>&1
if errorlevel 1 (python service.py --startup auto install) else (python service.py --startup auto update)
sc failure MiniAntivirusService reset= 86400 actions= restart/5000/restart/10000/restart/60000 >nul
sc failureflag MiniAntivirusService 1 >nul
python service.py start

rem 2) App giao dien: mo khi ban dang nhap
schtasks /Create /F /TN MiniAntivirusGuard /TR "\"%PY%\pythonw.exe\" \"%DEST%\mini_antivirus.py\" --tray" /SC ONLOGON /RL HIGHEST
powershell -NoProfile -Command "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero); Set-ScheduledTask -TaskName MiniAntivirusGuard -Settings $s" >nul
schtasks /Run /TN MiniAntivirusGuard >nul

sc query MiniAntivirusService
pause
exit /b 0

:need_admin
echo Hay chuot phai file nay va chon "Run as administrator".
pause
exit /b 1

:bad_python
echo Python phai duoc cai "for all users" (nam trong Program Files). Dang dung: %PY%
pause
exit /b 1

:failed
echo Cai dat that bai, xem loi o tren.
pause
exit /b 1
