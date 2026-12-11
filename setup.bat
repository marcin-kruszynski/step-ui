@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
set "bundled="
set "https="
set "lan="
set "loopback="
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
if /i "%~1"=="--lan" (set "lan=1"& goto next)
if /i "%~1"=="--loopback" (set "loopback=1"& goto next)
if /i "%~1"=="--no-build" (set "no_build=1"& goto next)
if /i "%~1"=="--override" (
    if defined override goto invalid
    if "%~2"=="" goto invalid
    set "override=%~2"
    shift
    goto next
)
for %%a in (configure up down stop status logs admin pull fingerprint test-issuance) do if /i "%~1"=="%%a" (
    if defined action goto invalid
    set "action=%%a"
    goto next
)
goto invalid

:next
shift
goto parse

:dispatch
if defined lan if defined loopback (
    echo Choose either --lan or --loopback. 1>&2
    exit /b 2
)
if not defined action set "action=up"
if defined no_build if not "%action%"=="up" goto invalid
if "%action%"=="configure" goto wizard
if "%action%"=="up" if not defined no_build if not defined override if not defined CA_URL if not defined COMPOSE_FILE if not defined COMPOSE_ENV_FILES if not exist .env (
    powershell.exe -NoProfile -NonInteractive -Command "if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { exit 1 }" >nul 2>nul
    if not errorlevel 1 goto wizard
)
if defined lan (
    set "STEP_UI_BIND_ADDRESS=0.0.0.0"
    set "STEP_UI_LAN_REQUESTED=1"
    set "STEP_UI_LOOPBACK_REQUESTED=0"
)
if defined loopback (
    set "STEP_UI_BIND_ADDRESS=127.0.0.1"
    set "STEP_UI_LAN_REQUESTED=0"
    set "STEP_UI_LOOPBACK_REQUESTED=1"
    if not defined STEP_UI_HOST set "STEP_UI_HOST=localhost"
)
if defined https set "files=-f docker-compose.yml"
if defined bundled set "files=-f docker-compose.yml"
if defined lan set "files=-f docker-compose.yml"
if defined loopback set "files=-f docker-compose.yml"
if defined override if not defined files (
    call :append_override
    if errorlevel 1 exit /b 1
)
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
call :retire_deselected_services || exit /b 1
if defined no_build goto prebuilt
call :build_revision
call :compose up -d --build
if errorlevel 1 exit /b 1
call :compose exec backend ./main setup
exit /b %errorlevel%

:prebuilt
call :compose up -d --no-build --pull never
exit /b %errorlevel%

:build_revision
if defined GIT_SHA exit /b 0
for /f %%r in ('git rev-parse --short^=12 HEAD 2^>nul') do set "GIT_SHA=%%r"
if not defined GIT_SHA exit /b 0
for /f "delims=" %%r in ('git status --porcelain -- . 2^>nul') do goto dirty_revision
exit /b 0
:dirty_revision
set "GIT_SHA=%GIT_SHA%-dirty"
exit /b 0

:append_override
set "saved_files=docker-compose.yml"
set "separator=;"
docker compose -f docker-compose.yml config --quiet || exit /b 1
for /f "tokens=1,* delims==" %%k in ('docker compose -f docker-compose.yml config --environment ^| findstr /b /c:"COMPOSE_FILE=" /c:"COMPOSE_PATH_SEPARATOR="') do (
    if "%%k"=="COMPOSE_FILE" set "saved_files=%%l"
    if "%%k"=="COMPOSE_PATH_SEPARATOR" set "separator=%%l"
)
set "COMPOSE_PATH_SEPARATOR=%separator%"
set "COMPOSE_FILE=%saved_files%%separator%%override%"
set "override="
exit /b 0

:compose
if defined override (
    docker compose %files% -f "%override%" %*
) else (
    docker compose %files% %*
)
exit /b %errorlevel%

:retire_deselected_services
call :compose config --quiet || exit /b 1
set "extra_file_args="
if defined override set extra_file_args=-f "%override%"
for %%s in (caddy init-tls step-ca init-ca) do set "selected_%%s="
for /f "delims=" %%s in ('docker compose %files% %extra_file_args% config --services') do set "selected_%%s=1"
set "retire="
for /f "tokens=1,2" %%i in ('docker compose %files% %extra_file_args% ps -a --orphans --no-trunc --format "{{.ID}} {{.Service}}"') do (
    for %%s in (caddy init-tls step-ca init-ca) do (
        if "%%j"=="%%s" if not defined selected_%%s call :retire_container %%i
    )
)
if defined retire (
    docker stop %retire% || exit /b 1
    docker rm %retire% || exit /b 1
)
exit /b 0

:retire_container
set "retire=%retire% %~1"
exit /b 0

:wizard
set "wizard_flags="
if defined bundled set "wizard_flags=--with-ca"
if defined https set "wizard_flags=%wizard_flags% --https"
if defined lan set "wizard_flags=%wizard_flags% --lan"
if defined loopback set "wizard_flags=%wizard_flags% --loopback"
if defined override goto wizard_override
docker run --rm -it --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 -v "%CD%:/workspace:z" -w /workspace python:3.13-alpine python -IB scripts/configure.py %wizard_flags%
goto wizard_start

:wizard_override
docker run --rm -it --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 -v "%CD%:/workspace:z" -w /workspace python:3.13-alpine python -IB scripts/configure.py %wizard_flags% --override "%override%"

:wizard_start
if errorlevel 1 exit /b 1
rem Apply the answers just saved, even if the terminal has older values.
for %%v in (COMPOSE_FILE COMPOSE_PATH_SEPARATOR COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE STEP_UI_BIND_ADDRESS STEP_UI_LAN_REQUESTED STEP_UI_LOOPBACK_REQUESTED STEP_UI_HOST STEP_UI_TLS_MODE STEP_UI_PORT STEP_UI_API_PORT STEP_UI_HTTPS_PORT STEP_UI_HTTPS_BIND BUNDLED_CA_BIND BUNDLED_CA_HOST BUNDLED_CA_PORT BUNDLED_CA_MAX_CERT_DAYS CA_URL CA_ROOT_FINGERPRINT PROVISIONER_NAME PROVISIONER_PASSWORD STEP_UI_ORIGIN CORS_ALLOWED_ORIGIN API_URL NEXT_PUBLIC_API_URL) do set "%%v="
set "override="
call :retire_deselected_services || exit /b 1
call :build_revision
docker compose up -d --build
if errorlevel 1 exit /b 1
docker compose exec backend ./main setup
exit /b %errorlevel%

:invalid
call :help 1>&2
exit /b 2

:help
echo Usage: setup.bat [--with-ca] [--https] [--lan ^| --loopback] [--override FILE] [--no-build] [ACTION]
echo Actions: up (default), configure (guided start), down, stop, status, logs, admin, pull, fingerprint, test-issuance
exit /b 0
