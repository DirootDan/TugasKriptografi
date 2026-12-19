@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul 2>&1

REM Launcher satu-perintah Windows untuk Academic Digital Signature System
REM Penggunaan:
REM   run.bat           -> Menjalankan aplikasi CLI utama (Menu 1-7)
REM   run.bat --check   -> Memeriksa lingkungan dan kelengkapan dataset
REM   run.bat --test    -> Menjalankan seluruh unit test otomatis

cd /d "%~dp0"

set "PY_MODE="
set "VENV_PY=%~dp0.venv\Scripts\python.exe"

REM 1. Gunakan .venv lokal jika sudah tersedia
if exist "%VENV_PY%" (
    "%VENV_PY%" -c "import sys" >nul 2>&1
    if !errorlevel! equ 0 set "PY_MODE=venv"
)

REM 2. Jika belum ada .venv, cari Python sistem (py -3, python, python3, atau uv)
if not defined PY_MODE (
    where py >nul 2>&1
    if !errorlevel! equ 0 (
        py -3 -c "import sys" >nul 2>&1
        if !errorlevel! equ 0 set "PY_MODE=py3"
    )
)

if not defined PY_MODE (
    where python >nul 2>&1
    if !errorlevel! equ 0 (
        python -c "import sys" >nul 2>&1
        if !errorlevel! equ 0 set "PY_MODE=python"
    )
)

if not defined PY_MODE (
    where python3 >nul 2>&1
    if !errorlevel! equ 0 (
        python3 -c "import sys" >nul 2>&1
        if !errorlevel! equ 0 set "PY_MODE=python3"
    )
)

if not defined PY_MODE (
    where uv >nul 2>&1
    if !errorlevel! equ 0 (
        echo [INFO] Membuat virtual environment dengan uv...
        uv venv "%~dp0.venv"
        if !errorlevel! equ 0 (
            uv pip install --python "%VENV_PY%" -r "%~dp0requirements.txt"
            if !errorlevel! equ 0 set "PY_MODE=venv"
        )
    )
)

if not defined PY_MODE (
    echo [ERROR] Python 3.10+ tidak ditemukan pada sistem ini.
    echo         Silakan install Python dari https://www.python.org/downloads/
    echo         atau pasang uv lalu jalankan ulang run.bat.
    exit /b 1
)

REM 3. Cek apakah pycryptodome atau cryptography sudah terpasang
set "HAS_CRYPTO=0"
if "%PY_MODE%"=="venv" (
    "%VENV_PY%" -c "import importlib.util, sys; ok = importlib.util.find_spec('Crypto') or importlib.util.find_spec('cryptography'); sys.exit(0 if ok else 1)" >nul 2>&1
    if !errorlevel! equ 0 set "HAS_CRYPTO=1"
)
if "%PY_MODE%"=="py3" (
    py -3 -c "import importlib.util, sys; ok = importlib.util.find_spec('Crypto') or importlib.util.find_spec('cryptography'); sys.exit(0 if ok else 1)" >nul 2>&1
    if !errorlevel! equ 0 set "HAS_CRYPTO=1"
)
if "%PY_MODE%"=="python" (
    python -c "import importlib.util, sys; ok = importlib.util.find_spec('Crypto') or importlib.util.find_spec('cryptography'); sys.exit(0 if ok else 1)" >nul 2>&1
    if !errorlevel! equ 0 set "HAS_CRYPTO=1"
)
if "%PY_MODE%"=="python3" (
    python3 -c "import importlib.util, sys; ok = importlib.util.find_spec('Crypto') or importlib.util.find_spec('cryptography'); sys.exit(0 if ok else 1)" >nul 2>&1
    if !errorlevel! equ 0 set "HAS_CRYPTO=1"
)

if "%HAS_CRYPTO%"=="0" (
    echo [INFO] Pustaka kriptografi belum terpasang. Menyiapkan .venv lokal...
    if not exist "%VENV_PY%" (
        if "%PY_MODE%"=="py3" py -3 -m venv "%~dp0.venv"
        if "%PY_MODE%"=="python" python -m venv "%~dp0.venv"
        if "%PY_MODE%"=="python3" python3 -m venv "%~dp0.venv"
        if not exist "%VENV_PY%" (
            echo [ERROR] Gagal membuat virtual environment .venv.
            exit /b 1
        )
    )
    set "PY_MODE=venv"
    "%VENV_PY%" -m pip --version >nul 2>&1
    if !errorlevel! equ 0 (
        "%VENV_PY%" -m pip install -r "%~dp0requirements.txt"
    ) else (
        where uv >nul 2>&1
        if !errorlevel! equ 0 (
            uv pip install --python "%VENV_PY%" -r "%~dp0requirements.txt"
        ) else (
            "%VENV_PY%" -m ensurepip --upgrade >nul 2>&1
            "%VENV_PY%" -m pip install -r "%~dp0requirements.txt"
        )
    )
    if !errorlevel! neq 0 (
        echo [ERROR] Gagal memasang dependensi dari requirements.txt.
        exit /b 1
    )
)

REM 4. Jalankan mode yang dipilih (--test atau aplikasi utama)
if /i "%~1"=="--test" (
    if "%PY_MODE%"=="venv"    "%VENV_PY%" -m unittest discover -s tests -v
    if "%PY_MODE%"=="py3"     py -3 -m unittest discover -s tests -v
    if "%PY_MODE%"=="python"  python -m unittest discover -s tests -v
    if "%PY_MODE%"=="python3" python3 -m unittest discover -s tests -v
    exit /b !errorlevel!
)

if "%PY_MODE%"=="venv"    "%VENV_PY%" "%~dp0academic_digital_signature.py" %*
if "%PY_MODE%"=="py3"     py -3 "%~dp0academic_digital_signature.py" %*
if "%PY_MODE%"=="python"  python "%~dp0academic_digital_signature.py" %*
if "%PY_MODE%"=="python3" python3 "%~dp0academic_digital_signature.py" %*
exit /b !errorlevel!