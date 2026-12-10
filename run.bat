@echo off
setlocal enabledelayedexpansion
title RustPing Launcher

REM Always run from the repository directory (important when launched as Administrator)
cd /d "%~dp0"

set "URL=http://127.0.0.1:8000/"
set "REPO_URL=https://github.com/karthik558/RustPing.git"
set "BINARY=target\release\RustPing.exe"

echo ========================================
echo   RustPing Launcher (Windows)
echo ========================================

REM 1. Fast internet connectivity check (never hang when offline)
set "ONLINE=0"
where curl.exe >nul 2>&1
if %errorlevel%==0 (
    curl.exe -sI --connect-timeout 3 --max-time 5 https://github.com >nul 2>&1
    if !errorlevel!==0 set "ONLINE=1"
) else (
    ping -n 1 -w 2000 1.1.1.1 >nul 2>&1
    if !errorlevel!==0 set "ONLINE=1"
)

REM 2. Clone (if standalone) or pull repository updates if online
if not exist "Cargo.toml" (
    if "%ONLINE%"=="1" (
        where git >nul 2>&1
        if !errorlevel!==0 (
            echo [1/4] Cloning RustPing from %REPO_URL% ...
            if exist "RustPing\.git" (
                cd /d "RustPing"
            ) else (
                git clone "%REPO_URL%" "RustPing"
                if !errorlevel! neq 0 (
                    echo       Error: Failed to clone repository.
                    pause
                    exit /b 1
                )
                cd /d "RustPing"
            )
        ) else (
            echo Error: git is required to download RustPing ^(https://git-scm.com/^).
            pause
            exit /b 1
        )
    ) else (
        echo Error: No internet connection and RustPing files not found.
        pause
        exit /b 1
    )
)

set "PULLED_CHANGES=0"
if "%ONLINE%"=="1" (
    if exist ".git" (
        where git >nul 2>&1
        if !errorlevel!==0 (
            echo [1/4] Internet detected. Pulling latest updates from %REPO_URL% ...
            set "OLD_HEAD="
            for /f "delims=" %%i in ('git rev-parse HEAD 2^>nul') do set "OLD_HEAD=%%i"

            set "STASHED=0"
            git diff --quiet >nul 2>&1
            if !errorlevel! neq 0 set "NEED_STASH=1"
            git diff --cached --quiet >nul 2>&1
            if !errorlevel! neq 0 set "NEED_STASH=1"

            if defined NEED_STASH (
                echo       Saving local changes temporarily...
                git stash push -m "rustping-auto-stash" >nul 2>&1
                if !errorlevel!==0 set "STASHED=1"
            )

            set "GIT_TERMINAL_PROMPT=0"
            git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=5 pull --rebase "%REPO_URL%" main >nul 2>&1
            if !errorlevel! neq 0 git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=5 pull --rebase
            if !errorlevel!==0 (
                set "NEW_HEAD="
                for /f "delims=" %%i in ('git rev-parse HEAD 2^>nul') do set "NEW_HEAD=%%i"
                if defined OLD_HEAD if not "!OLD_HEAD!"=="!NEW_HEAD!" (
                    set "PULLED_CHANGES=1"
                    echo       Repository updated.
                ) else (
                    echo       Already up to date.
                )
            ) else (
                echo       Warning: Could not pull updates. Continuing with local files.
            )

            if "!STASHED!"=="1" (
                echo       Restoring local changes...
                git stash pop >nul 2>&1
                if !errorlevel! neq 0 echo       Warning: Stash restore had conflicts; check 'git status'.
            )
        ) else (
            echo [1/4] git not found. Skipping pull.
        )
    ) else (
        echo [1/4] Not a git repository. Skipping pull.
    )
) else (
    echo [1/4] No internet connection. Skipping git pull and running offline.
)

REM 3. Frontend dependencies & build
echo [2/4] Checking frontend dependencies and build...
set "NEED_NPM_INSTALL=0"
set "NEED_WEB_BUILD=0"

if not exist "node_modules" set "NEED_NPM_INSTALL=1"
if not exist "static\app" set "NEED_WEB_BUILD=1"
if "%PULLED_CHANGES%"=="1" set "NEED_WEB_BUILD=1"

if "%NEED_NPM_INSTALL%"=="1" (
    where npm >nul 2>&1
    if !errorlevel!==0 (
        if "%ONLINE%"=="1" (
            echo       Installing npm dependencies...
            call npm install
        ) else (
            echo       Offline and node_modules missing; skipping npm install.
        )
    ) else (
        if not exist "static\app" (
            echo       Error: Node.js/npm is required ^(https://nodejs.org/^).
            pause
            exit /b 1
        )
    )
) else if "%PULLED_CHANGES%"=="1" if "%ONLINE%"=="1" (
    where npm >nul 2>&1
    if !errorlevel!==0 (
        echo       Updating npm dependencies...
        call npm install
    )
)

if "%NEED_WEB_BUILD%"=="1" (
    if exist "node_modules" (
        where npm >nul 2>&1
        if !errorlevel!==0 (
            echo       Building Vue 3 frontend...
            call npm run build
            if !errorlevel! neq 0 (
                echo       Error: Frontend build failed.
                if not exist "static\app" (
                    pause
                    exit /b 1
                )
            )
        )
    )
) else (
    echo       Frontend already built.
)

REM 4. Rust backend build
echo [3/4] Checking Rust backend...
where cargo >nul 2>&1
if %errorlevel%==0 (
    if "%ONLINE%"=="1" (
        if not exist "%BINARY%" (
            echo       Building RustPing ^(release^)...
            call cargo build --release
        ) else if "%PULLED_CHANGES%"=="1" (
            echo       Rebuilding RustPing ^(release^)...
            call cargo build --release
        ) else (
            call cargo build --release --offline >nul 2>&1
            if !errorlevel! neq 0 call cargo build --release
        )
    ) else (
        if not exist "%BINARY%" (
            echo       Building RustPing ^(offline release^)...
            call cargo build --release --offline
            if !errorlevel! neq 0 (
                echo       Error: Offline build failed and no prebuilt binary exists.
                pause
                exit /b 1
            )
        ) else (
            echo       Using existing release binary ^(offline mode^).
        )
    )
) else (
    if not exist "%BINARY%" (
        echo       Error: Rust/Cargo is not installed ^(https://rustup.rs/^).
        pause
        exit /b 1
    )
    echo       Cargo not found, using existing release binary.
)

if not exist "%BINARY%" (
    echo Error: Binary not found at %BINARY%
    pause
    exit /b 1
)

REM 5. Print formatted summary of live website and loaded devices
if "%ONLINE%"=="1" (
    if "%PULLED_CHANGES%"=="1" (
        set "NET_MODE=Online (repository updated)"
    ) else (
        set "NET_MODE=Online (up to date)"
    )
) else (
    set "NET_MODE=Offline (running local files)"
)

echo.
echo ========================================================================
echo   RustPing - Live Service Summary
echo ========================================================================
echo   Live Website     : %URL%
echo   Repository       : %REPO_URL%
echo   Network Mode     : %NET_MODE%
echo   Platform         : Windows
echo   Binary           : %BINARY%
echo ------------------------------------------------------------------------
echo   Press Ctrl+C to stop the server.
echo ========================================================================
echo.

REM 6. Open browser once server is ready, then start RustPing
echo [4/4] Starting RustPing server...
start "" /b cmd /c "timeout /t 2 /nobreak >nul & echo. & echo ------------------------------------------------------------------------ & echo   [READY] Live website loaded: %URL% & echo ------------------------------------------------------------------------ & start "" "%URL%""

REM Stage the supervisor outside target so Windows can replace the server executable.
setlocal disabledelayedexpansion
set "SUPERVISOR_DIR="
for /f "delims=" %%i in ('powershell.exe -NoProfile -NonInteractive -Command "Join-Path ([IO.Path]::GetTempPath()) ('rustping-launcher-' + [guid]::NewGuid().ToString('N'))"') do set "SUPERVISOR_DIR=%%i"
if not defined SUPERVISOR_DIR exit /b 1
mkdir "%SUPERVISOR_DIR%" || exit /b 1
copy /y "%BINARY%" "%SUPERVISOR_DIR%\RustPing.exe" >nul || exit /b 1
"%SUPERVISOR_DIR%\RustPing.exe" --supervise "%BINARY%"
set "EXIT_CODE=%errorlevel%"
del /q "%SUPERVISOR_DIR%\RustPing.exe" "%SUPERVISOR_DIR%\previous.exe" 2>nul
rmdir "%SUPERVISOR_DIR%" 2>nul
if %EXIT_CODE% neq 0 (
    echo.
    echo RustPing exited with code %EXIT_CODE%.
    pause
)
exit /b %EXIT_CODE%
