@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
set "bundled="
set "https="
set "no_build="
set "override="
set "action="
set "files="

:parse
if "%~1"=="" goto dispatch
if /i "%~1"=="--help" goto help
if /i "%~1"=="-h" goto help
if /i "%~1"=="--with-ca" (set "bundled=1"& goto next)
if /i "%~1"=="--https" (set "https=1"& goto next)
if /i "%~1"=="--no-build" (set "no_build=1"& goto next)
if /i "%~1"=="--override" (
    if defined override goto invalid
    if "%~2"=="" goto invalid
    set "override=%~2"
    shift
    goto next
)
for %%a in (up down stop status logs admin pull fingerprint test-issuance) do if /i "%~1"=="%%a" (
    if defined action goto invalid
    set "action=%%a"
    goto next
)
goto invalid

:next
shift
goto parse

:dispatch
if not defined action set "action=up"
if defined no_build if not "%action%"=="up" goto invalid
if defined https set "files=-f docker-compose.yml"
if defined bundled set "files=-f docker-compose.yml"
if defined override set "files=-f docker-compose.yml"
if defined https set "files=%files% -f docker-compose.https.yml"
if defined bundled set "files=%files% -f docker-compose.ca.yml"
if "%action%"=="up" goto up
set "compose_args=%action%"
if "%action%"=="status" set "compose_args=ps -a"
if "%action%"=="logs" set "compose_args=logs --tail=100"
if "%action%"=="admin" set "compose_args=exec backend ./main admin create"
if "%action%"=="fingerprint" set "compose_args=exec -T backend ./main fingerprint"
if "%action%"=="test-issuance" set "compose_args=exec -T backend ./main test-issuance"
call :compose %compose_args%
exit /b %errorlevel%

:up
docker compose version >nul 2>&1 || exit /b 1
if not defined bundled if not exist .env if not defined CA_URL if not defined override if not defined COMPOSE_ENV_FILES (
    copy example.env .env >nul || exit /b 1
    echo Fill in your CA settings in .env, then repeat the command.
    exit /b 0
)
if defined https if not defined override for %%f in (tls\cert.pem tls\privkey.pem) do (
    if not exist "%%f" goto missing_tls
    if "%%~zf"=="0" goto missing_tls
)
if defined no_build goto prebuilt
call :compose up -d --build
if errorlevel 1 exit /b 1
call :compose exec backend ./main setup
exit /b %errorlevel%

:prebuilt
call :compose up -d --no-build --pull never
exit /b %errorlevel%

:compose
if defined override (
    docker compose %files% -f "%override%" %*
) else (
    docker compose %files% %*
)
exit /b %errorlevel%

:missing_tls
echo HTTPS requires tls/cert.pem and tls/privkey.pem. See README.md. 1>&2
exit /b 1

:invalid
call :help 1>&2
exit /b 2

:help
echo Usage: setup.bat [--with-ca] [--https] [--override FILE] [--no-build] [ACTION]
echo Actions: up (default), down, stop, status, logs, admin, pull, fingerprint, test-issuance
exit /b 0
