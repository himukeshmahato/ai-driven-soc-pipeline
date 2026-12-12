#!/usr/bin/env bash
# This script installs my SOC project on my machine (Debian).
#
# You can run it many times. It is safe. It will not delete your
# .env file. It only makes the service again with same settings.
#
# How to run:
#   cd ~/soc-pipeline && bash install.sh
#
# It may ask your sudo password one time. Sudo is needed to make
# the systemd service. All other work is done by your normal user.
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_USER="${SUDO_USER:-$(id -un)}"
SERVICE_NAME="soc-pipeline"
PORT="${SOC_PORT:-8000}"

cd "$APP_DIR"
echo "==> Installing SOC pipeline in $APP_DIR (user: $APP_USER, port: $PORT)"

# --- Step 1: Python venv and libraries ------------------------------------
if [ ! -x ".venv/bin/python" ]; then
    echo "==> Creating virtual environment"
    python3 -m venv .venv
fi
echo "==> Installing Python dependencies"
.venv/bin/pip install --upgrade pip --quiet
.venv/bin/pip install -r requirements.txt --quiet

# --- Step 2: .env file ------------------------------------------------------
if [ ! -f ".env" ]; then
    cp .env.example .env
    chmod 600 .env
    echo ""
    echo "!!  Created .env from .env.example."
    echo "!!  Edit it now and set at least SOC_TOKEN to a long random value:"
    echo "!!      openssl rand -hex 32"
    echo "!!      nano $APP_DIR/.env"
    echo ""
else
    echo "==> Keeping existing .env"
fi

# --- Step 3: AI model check (if it fails, project still runs) --------------
if command -v ollama >/dev/null 2>&1; then
    MODEL="$(grep -E '^OLLAMA_MODEL=' .env | cut -d= -f2- || true)"
    MODEL="${MODEL:-qwen2.5:1.5b}"
    if ollama list 2>/dev/null | grep -q "^${MODEL%%:*}"; then
        echo "==> Ollama model $MODEL is already pulled"
    else
        echo "==> Pulling Ollama model $MODEL (small, ~1 GB)"
        ollama pull "$MODEL" || echo "!!  Model pull failed; run 'ollama pull $MODEL' manually."
    fi
else
    echo "!!  Ollama not found in PATH. Triage will use the rule-based"
    echo "!!  fallback until Ollama is installed and the model is pulled."
fi

# --- Step 4: make systemd service, so server starts by itself --------------
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
echo "==> Writing systemd unit $UNIT_FILE"

UNIT_CONTENT="[Unit]
Description=SOC pipeline (Render log ingestion + Ollama triage)
After=network.target

[Service]
Type=simple
User=$APP_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=-$APP_DIR/.env
ExecStart=$APP_DIR/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port $PORT
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"

if [ "$(id -u)" -eq 0 ]; then
    printf '%s' "$UNIT_CONTENT" > "$UNIT_FILE"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME"
    systemctl restart "$SERVICE_NAME"
else
    printf '%s' "$UNIT_CONTENT" | sudo tee "$UNIT_FILE" >/dev/null
    sudo systemctl daemon-reload
    sudo systemctl enable "$SERVICE_NAME"
    sudo systemctl restart "$SERVICE_NAME"
fi

echo ""
echo "==> Done. Useful commands:"
echo "    systemctl status $SERVICE_NAME"
echo "    journalctl -u $SERVICE_NAME -f"
echo "    curl http://127.0.0.1:$PORT/health"
echo ""
echo "Next: expose port $PORT as a private HTTPS port in the Instabox"
echo "dashboard, then point the Render app at that URL with the same"
echo "SOC_TOKEN you put in .env (and in Render's environment variables)."
