@echo off
REM SkillGuard 배포본 만들기. 더블클릭하면 됩니다.
REM 기존 zip 안의 파이썬 런타임을 그대로 다시 씁니다 — 런타임이 같아야
REM 지문(해시)의 의미가 유지됩니다.
setlocal
cd /d "%~dp0"
chcp 65001 >nul

echo.
echo === SkillGuard 배포본 만들기 ===
echo.

if not exist "dist\SkillGuard-Portable.zip" (
  echo [중단] dist\SkillGuard-Portable.zip 이 없습니다.
  echo        이전 배포본이 있어야 런타임을 꺼낼 수 있습니다.
  pause & exit /b 1
)

REM 1) 런타임 꺼내기 (이미 꺼내 뒀으면 건너뜀)
if exist "_runtime\python\python.exe" (
  echo [1/3] 런타임 이미 준비됨 — 건너뜀
) else (
  echo [1/3] 이전 zip 에서 파이썬 런타임 꺼내는 중... 잠시 걸립니다
  if exist "_runtime" rmdir /s /q "_runtime"
  mkdir "_runtime"
  powershell -NoProfile -Command ^
    "Add-Type -A System.IO.Compression.FileSystem;" ^
    "$z=[IO.Compression.ZipFile]::OpenRead((Resolve-Path 'dist\SkillGuard-Portable.zip'));" ^
    "$n=0;" ^
    "foreach($e in $z.Entries){" ^
    "  if($e.FullName -like 'SkillGuard/python/*' -and $e.Name -ne ''){" ^
    "    $rel=$e.FullName.Substring('SkillGuard/'.Length) -replace '/','\';" ^
    "    $out=Join-Path '_runtime' $rel;" ^
    "    $d=Split-Path $out -Parent; if(!(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};" ^
    "    [IO.Compression.ZipFileExtensions]::ExtractToFile($e,$out,$true); $n++ } };" ^
    "$z.Dispose(); Write-Host ('      ' + $n + ' 개 파일')"
  if errorlevel 1 ( echo [중단] 런타임을 꺼내지 못했습니다. & pause & exit /b 1 )
)

REM 2) 빌드
echo [2/3] 배포본 만드는 중...
"_runtime\python\python.exe" tools\build.py --runtime "_runtime\python" --out "dist\SkillGuard-Portable-1.3.0.zip"
if errorlevel 1 ( echo [중단] 빌드 실패. & pause & exit /b 1 )

REM 3) 지문 다시 확인
echo.
echo [3/3] 만들어진 파일의 지문:
certutil -hashfile "dist\SkillGuard-Portable-1.3.0.zip" SHA256 | findstr /r "^[0-9a-f]"

echo.
echo === 끝났습니다 ===
echo  위 'package sha256' 값을 알려 주세요. 사이트에 넣고 배포하겠습니다.
echo.
pause
