@echo off
chcp 65001 >nul
title SkillGuard
cd /d "%~dp0"

if not exist "python\pythonw.exe" goto NOPY
if not exist "skillguard\ui\index.html" goto NOFILE

rem 바로 뜨지 않으면 원인을 알 수 없으므로 먼저 조용히 확인한다
python\python.exe -c "import tkinter, skillguard.tray, skillguard.server" 2>"%TEMP%\sg_check.txt"
if errorlevel 1 goto BROKEN

start "" "%~dp0python\pythonw.exe" -m skillguard --tray
exit /b 0

:BROKEN
echo.
echo   SkillGuard 를 시작하지 못했습니다.
echo   ----------------------------------------
type "%TEMP%\sg_check.txt"
echo   ----------------------------------------
echo.
python\python.exe -m skillguard --diagnose
echo.
echo   위 내용을 그대로 알려 주시면 원인을 잡겠습니다.
echo.
pause
exit /b 1

:NOPY
echo.
echo   압축을 풀지 않고 실행하셨습니다.
echo   폴더에 풀어서 그 안의 SkillGuard.cmd 를 눌러 주세요.
echo.
pause
exit /b 1

:NOFILE
echo.
echo   파일이 온전하지 않습니다. 압축을 다시 풀어 주세요.
echo.
pause
exit /b 1
