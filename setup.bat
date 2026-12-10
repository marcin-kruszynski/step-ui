@echo off
cd /d "%~dp0"
docker compose version >nul 2>&1
if errorlevel 1 exit /b 1
if not exist .env (
    copy example.env .env >nul
    echo Fill in your CA settings in .env, then run setup.bat again.
    exit /b 0
)
docker compose up -d --build
if errorlevel 1 exit /b 1
echo For a new installation, run: docker compose exec backend ./main admin create
echo Open http://localhost:3000 and sign in.
