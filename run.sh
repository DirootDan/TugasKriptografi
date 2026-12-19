#!/usr/bin/env bash
# Launcher satu-perintah macOS/Linux untuk Academic Digital Signature System
# Penggunaan:
#   ./run.sh           -> Menjalankan aplikasi CLI utama (Menu 1-7)
#   ./run.sh --check   -> Memeriksa lingkungan dan kelengkapan dataset
#   ./run.sh --test    -> Menjalankan seluruh unit test otomatis

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VENV_PY="$SCRIPT_DIR/.venv/bin/python"
PY_CMD=""

if [[ -x "$VENV_PY" ]]; then
    PY_CMD="$VENV_PY"
elif command -v python3 >/dev/null 2>&1; then
    PY_CMD="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PY_CMD="$(command -v python)"
else
    echo "[ERROR] Python 3.10+ tidak ditemukan. Silakan pasang Python terlebih dahulu."
    exit 1
fi

has_crypto() {
    "$1" -c "import importlib.util, sys; ok = importlib.util.find_spec('Crypto') or importlib.util.find_spec('cryptography'); sys.exit(0 if ok else 1)" >/dev/null 2>&1
}

if ! has_crypto "$PY_CMD"; then
    echo "[INFO] Pustaka kriptografi belum terpasang. Menyiapkan virtual environment .venv..."
    if [[ ! -x "$VENV_PY" ]]; then
        "$PY_CMD" -m venv "$SCRIPT_DIR/.venv"
    fi
    PY_CMD="$VENV_PY"
    "$PY_CMD" -m pip install -r "$SCRIPT_DIR/requirements.txt"
fi

if [[ "${1:-}" == "--test" ]]; then
    exec "$PY_CMD" -m unittest discover -s tests -v
fi

exec "$PY_CMD" "$SCRIPT_DIR/academic_digital_signature.py" "$@"
