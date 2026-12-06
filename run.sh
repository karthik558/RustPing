#!/usr/bin/env bash
# RustPing launcher for macOS and Linux
# - Checks internet connectivity (fast timeout)
# - Safely pulls latest repository updates when online (preserving local edits)
# - Installs/builds frontend and Rust backend dependencies if needed
# - Starts RustPing and opens the web console in your default browser

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

URL="http://127.0.0.1:8000/"
REPO_URL="https://github.com/karthik558/RustPing.git"
BINARY="./target/release/RustPing"
OS_NAME="$(uname -s)"

# Ensure Cargo is in PATH (useful when launched from GUI/Finder)
if [ -d "$HOME/.cargo/bin" ] && [[ ":$PATH:" != *":$HOME/.cargo/bin:"* ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi

echo "========================================"
echo "  RustPing Launcher ($OS_NAME)"
echo "========================================"

# 1. Fast internet connectivity check (never hang when offline)
ONLINE=0
if command -v curl >/dev/null 2>&1; then
    if curl -sI --connect-timeout 3 --max-time 5 https://github.com >/dev/null 2>&1; then
        ONLINE=1
    fi
elif command -v ping >/dev/null 2>&1; then
    if [ "$OS_NAME" = "Darwin" ]; then
        ping -c 1 -t 2 1.1.1.1 >/dev/null 2>&1 && ONLINE=1
    else
        ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1 && ONLINE=1
    fi
fi

# 2. Clone (if standalone) or pull repository updates if online
PULLED_CHANGES=0
if [ ! -f "Cargo.toml" ]; then
    if [ "$ONLINE" -eq 1 ]; then
        if command -v git >/dev/null 2>&1; then
            echo "[1/4] Cloning RustPing from $REPO_URL ..."
            if [ -d "RustPing/.git" ]; then
                cd "RustPing" || exit 1
            else
                git clone "$REPO_URL" "RustPing" && cd "RustPing" || {
                    echo "      Error: Failed to clone repository."
                    exit 1
                }
            fi
        else
            echo "Error: git is required to download RustPing (https://git-scm.com/)."
            exit 1
        fi
    else
        echo "Error: No internet connection and RustPing files not found in $SCRIPT_DIR."
        exit 1
    fi
fi

if [ "$ONLINE" -eq 1 ]; then
    if [ -d ".git" ] && command -v git >/dev/null 2>&1; then
        echo "[1/4] Internet detected. Pulling latest updates from $REPO_URL ..."
        OLD_HEAD="$(git rev-parse HEAD 2>/dev/null || echo "")"

        STASHED=0
        if ! git diff --quiet 2>/dev/null || ! git diff --cached --quiet 2>/dev/null; then
            echo "      Saving local changes temporarily..."
            if git stash push -m "rustping-auto-stash" >/dev/null 2>&1; then
                STASHED=1
            fi
        fi

        if GIT_TERMINAL_PROMPT=0 git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=5 pull --rebase "$REPO_URL" main 2>/dev/null || GIT_TERMINAL_PROMPT=0 git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=5 pull --rebase; then
            NEW_HEAD="$(git rev-parse HEAD 2>/dev/null || echo "")"
            if [ -n "$OLD_HEAD" ] && [ "$OLD_HEAD" != "$NEW_HEAD" ]; then
                PULLED_CHANGES=1
                echo "      Repository updated."
            else
                echo "      Already up to date."
            fi
        else
            echo "      Warning: Could not pull updates. Continuing with local files."
        fi

        if [ "$STASHED" -eq 1 ]; then
            echo "      Restoring local changes..."
            git stash pop >/dev/null 2>&1 || echo "      Warning: Stash restore had conflicts; check 'git status'."
        fi
    else
        echo "[1/4] Not a git repository or git not installed. Skipping pull."
    fi
else
    echo "[1/4] No internet connection. Skipping git pull and running offline."
fi

# 3. Frontend dependencies & build
echo "[2/4] Checking frontend dependencies and build..."
NEED_NPM_INSTALL=0
NEED_WEB_BUILD=0

if [ ! -d "node_modules" ]; then
    NEED_NPM_INSTALL=1
fi
if [ ! -d "static/app" ] || [ "$PULLED_CHANGES" -eq 1 ]; then
    NEED_WEB_BUILD=1
fi

if [ "$NEED_NPM_INSTALL" -eq 1 ] || [ "$NEED_WEB_BUILD" -eq 1 ]; then
    if command -v npm >/dev/null 2>&1; then
        if [ "$NEED_NPM_INSTALL" -eq 1 ]; then
            if [ "$ONLINE" -eq 1 ]; then
                echo "      Installing npm dependencies..."
                npm install || echo "      Warning: npm install failed."
            else
                echo "      Offline and node_modules missing; skipping npm install."
            fi
        elif [ "$PULLED_CHANGES" -eq 1 ] && [ "$ONLINE" -eq 1 ]; then
            echo "      Updating npm dependencies..."
            npm install || true
        fi

        if [ "$NEED_WEB_BUILD" -eq 1 ] && [ -d "node_modules" ]; then
            echo "      Building Vue 3 frontend..."
            npm run build || {
                echo "      Error: Frontend build failed."
                [ ! -d "static/app" ] && exit 1
            }
        fi
    else
        if [ ! -d "static/app" ]; then
            echo "      Error: Node.js/npm is required to build the frontend (https://nodejs.org/)."
            exit 1
        fi
        echo "      npm not found, using existing static/app build."
    fi
else
    echo "      Frontend already built."
fi

# 4. Rust backend build
echo "[3/4] Checking Rust backend..."
if command -v cargo >/dev/null 2>&1; then
    if [ "$ONLINE" -eq 1 ]; then
        if [ ! -f "$BINARY" ] || [ "$PULLED_CHANGES" -eq 1 ]; then
            echo "      Building RustPing (release)..."
            cargo build --release || {
                echo "      Error: cargo build --release failed."
                [ ! -f "$BINARY" ] && exit 1
            }
        else
            cargo build --release --offline >/dev/null 2>&1 || cargo build --release || true
        fi
    else
        if [ ! -f "$BINARY" ]; then
            echo "      Building RustPing (offline release)..."
            cargo build --release --offline || {
                echo "      Error: Offline build failed and no prebuilt binary exists."
                exit 1
            }
        else
            echo "      Using existing release binary (offline mode)."
        fi
    fi
else
    if [ ! -f "$BINARY" ]; then
        echo "      Error: Rust/Cargo is not installed (https://rustup.rs/)."
        exit 1
    fi
    echo "      Cargo not found, using existing release binary."
fi

if [ ! -f "$BINARY" ]; then
    echo "Error: Binary not found at $BINARY"
    exit 1
fi

# Linux raw socket capability check for ICMP ping
if [ "$OS_NAME" = "Linux" ] && command -v getcap >/dev/null 2>&1 && command -v setcap >/dev/null 2>&1; then
    if ! getcap "$BINARY" 2>/dev/null | grep -q "cap_net_raw"; then
        echo "      Note: Granting cap_net_raw for ICMP ping (may prompt for sudo)..."
        sudo setcap cap_net_raw=+ep "$BINARY" || echo "      Warning: Could not set cap_net_raw; ICMP ping may require root."
    fi
fi

# 5. Print formatted summary of live website and loaded devices
if [ "$ONLINE" -eq 1 ]; then
    if [ "$PULLED_CHANGES" -eq 1 ]; then
        NET_MODE="Online (repository updated)"
    else
        NET_MODE="Online (up to date)"
    fi
else
    NET_MODE="Offline (running local files)"
fi

echo ""
echo "========================================================================"
echo "  RustPing - Live Service Summary"
echo "========================================================================"
printf "  %-16s : %s\n" "Live Website" "$URL"
printf "  %-16s : %s\n" "Repository" "$REPO_URL"
printf "  %-16s : %s\n" "Network Mode" "$NET_MODE"
printf "  %-16s : %s\n" "Platform" "$OS_NAME"
printf "  %-16s : %s\n" "Binary" "$BINARY"
echo "------------------------------------------------------------------------"
echo "  Press Ctrl+C to stop the server."
echo "========================================================================"
echo ""

# 6. Open browser once server is ready, then start RustPing
echo "[4/4] Starting RustPing server..."
(
    READY=0
    for _ in $(seq 1 30); do
        if command -v curl >/dev/null 2>&1; then
            if curl -s "$URL" >/dev/null 2>&1; then
                READY=1
                break
            fi
        fi
        sleep 1
    done
    if [ "$READY" -eq 1 ]; then
        echo ""
        echo "------------------------------------------------------------------------"
        echo "  [READY] Live website loaded: $URL"
        echo "------------------------------------------------------------------------"
    else
        echo ""
        echo "  [INFO] Opening browser at: $URL"
    fi
    if [ "$OS_NAME" = "Darwin" ]; then
        open "$URL" >/dev/null 2>&1 || true
    elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$URL" >/dev/null 2>&1 || true
    fi
) &

exec "$BINARY"
