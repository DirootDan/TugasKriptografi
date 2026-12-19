"""
Academic Digital Signature System — Aplikasi CLI Utama
======================================================

Mata Kuliah   : Kriptografi (UAS 2026)
Dosen Pengampu: Dr. Alb. Agung Hadhiatma, M.T.
Mahasiswa     : Dimas Rizky Andyanto (NIM: 245314004)
Program Studi : Informatika — Universitas Sanata Dharma

Deskripsi Ringkas:
------------------
Prototipe sistem tanda tangan digital untuk dokumen akademik berbasis:
- Fungsi Hash      : SHA-256 (Secure Hash Algorithm 256-bit)
- Kunci Publik     : RSA 2048-bit dengan skema tanda tangan RSA-PSS
                     (MGF1-SHA256, panjang salt 32 byte)

Struktur Menu Aplikasi:
-----------------------
A. DIGITAL SIGNATURE OPERATIONS
   1. Generate RSA Key Pair    : Membangkitkan pasangan kunci RSA-2048 (PEM).
   2. Calculate Document Hash  : Menghitung sidik jari SHA-256 dokumen.
   3. Sign Document            : Menandatangani dokumen dengan private key.

B. SECURITY EVALUATION
   4. Integrity Testing        : Menguji deteksi modifikasi dokumen/signature (I1–I5).
   5. Authentication Testing   : Menguji keaslian penandatangan & public key (A1–A3).
   6. Non-Repudiation Testing  : Evaluasi audit independen & asumsi kepercayaan (N1–N3).

   7. Exit                     : Keluar dari aplikasi.

Cara Menjalankan (setelah pull dari GitHub):
--------------------------------------------
1. Pasang dependensi: `pip install -r requirements.txt`
2. Jalankan aplikasi: `python academic_digital_signature.py`
3. (Opsional) Cek lingkungan & dataset: `python academic_digital_signature.py --check`
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Optional

from crypto_engine import (
    BASE_DIR,
    DEFAULT_RSA_BITS,
    DOCUMENTS_DIR,
    KEYS_DIR,
    SIGNATURES_DIR,
    MissingCryptoLibraryError,
    calculate_document_hash,
    evaluate_non_repudiation,
    generate_rsa_key_pair,
    get_active_backend,
    sign_document,
    verify_signature,
)
from setup_dataset import build_dataset, get_missing_dataset_files

# Lebar garis pemisah tampilan CLI agar rapi di terminal standar 80 kolom.
LINE_WIDTH = 56
HEADER_LINE = "=" * LINE_WIDTH
SUB_LINE = "-" * LINE_WIDTH


# =============================================================================
# UTILITAS INPUT & FORMAT TAMPILAN CLI
# =============================================================================
def _configure_console_utf8() -> None:
    """Memastikan output terminal Windows/Linux aman menampilkan karakter UTF-8."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _format_rel_path(path: Path) -> str:
    """Menampilkan path relatif terhadap root proyek agar ringkas dan mudah dibaca."""
    try:
        return str(path.resolve().relative_to(BASE_DIR))
    except ValueError:
        return str(path)


def _prompt_non_empty(label: str, default: Optional[str] = None) -> str:
    """Meminta input teks tidak kosong dari pengguna (mendukung nilai default opsional)."""
    while True:
        suffix = f" [{default}]" if default else ""
        value = input(f"{label}{suffix}: ").strip()
        if not value and default is not None:
            return default
        if value:
            return value
        print("  [!] Input tidak boleh kosong. Silakan ulangi.")


def _prompt_expected_result() -> str:
    """Meminta nilai Expected Result yang valid (`VALID` atau `INVALID`)."""
    while True:
        val = input("Expected Result [VALID/INVALID]: ").strip().upper()
        if val in ("VALID", "INVALID"):
            return val
        print("  [!] Masukkan hanya 'VALID' atau 'INVALID'.")


def _prompt_yes_no(label: str) -> bool:
    """Meminta input pilihan biner `[Y/N]` dari pengguna."""
    while True:
        val = input(f"{label}: ").strip().upper()
        if val in ("Y", "YES"):
            return True
        if val in ("N", "NO"):
            return False
        print("  [!] Masukkan hanya 'Y' atau 'N'.")


def _pause_return() -> None:
    """Menunggu tombol Enter sebelum kembali ke Menu Utama."""
    try:
        input("\nPress Enter to return to Main Menu...")
    except EOFError:
        pass


def _print_banner(title: str) -> None:
    """Mencetak judul sub-menu secara terpusat."""
    print(f"\n{HEADER_LINE}")
    print(title.center(LINE_WIDTH))
    print(HEADER_LINE)


# =============================================================================
# TAMPILAN MENU UTAMA
# =============================================================================
def print_main_menu() -> None:
    """Menampilkan menu utama Academic Digital Signature System."""
    print(f"\n{HEADER_LINE}")
    print("ACADEMIC DIGITAL SIGNATURE SYSTEM".center(LINE_WIDTH))
    print("RSA-PSS (2048-bit) + SHA-256 Prototype".center(LINE_WIDTH))
    print(HEADER_LINE)
    print("A. DIGITAL SIGNATURE OPERATIONS")
    print("   1. Generate RSA Key Pair")
    print("   2. Calculate Document Hash")
    print("   3. Sign Document")
    print()
    print("B. SECURITY EVALUATION")
    print("   4. Integrity Testing")
    print("   5. Authentication Testing")
    print("   6. Non-Repudiation Testing")
    print()
    print("   7. Exit")
    print(SUB_LINE)


# =============================================================================
# HANDLER MENU 1: GENERATE RSA KEY PAIR
# =============================================================================
def handle_generate_key_pair() -> None:
    """Menu 1: Membangkitkan pasangan kunci RSA (Private Key & Public Key PEM)."""
    _print_banner("GENERATE RSA KEY PAIR")
    print("Key Pair Generation (Format PEM, standar minimal 2048-bit)")
    print(SUB_LINE)

    bits_raw = _prompt_non_empty("Enter RSA Key Size (bit)", default=str(DEFAULT_RSA_BITS))
    try:
        key_size = int(bits_raw)
    except ValueError:
        print("  [!] Ukuran kunci harus berupa bilangan bulat (mis. 2048).")
        _pause_return()
        return

    priv_name = _prompt_non_empty("Enter Private Key Output File", default="university_private.pem")
    pub_name = _prompt_non_empty("Enter Public Key Output File ", default="university_public.pem")

    print(SUB_LINE)
    print("KEY GENERATION PROCESS")
    try:
        result = generate_rsa_key_pair(priv_name, pub_name, key_size=key_size, overwrite=True)
        print(f"Algorithm      : {result['algorithm']}-{result['key_size']} (PEM)")
        print(f"Private Key    : {_format_rel_path(result['private_key_path'])}")
        print(f"Public Key     : {_format_rel_path(result['public_key_path'])}")
        print(f"Key Fingerprint: {str(result['public_key_fingerprint'])[:32]}...")
        print(f"Generation Time: {result['elapsed_ms']:.2f} ms")
        print("Status         : SUCCESS")
    except (ValueError, OSError, MissingCryptoLibraryError) as exc:
        print(f"Status         : FAILED ({exc})")

    _pause_return()


# =============================================================================
# HANDLER MENU 2: CALCULATE DOCUMENT HASH
# =============================================================================
def handle_calculate_hash() -> None:
    """Menu 2: Menghitung nilai hash SHA-256 (Message Digest) dari dokumen."""
    _print_banner("CALCULATE DOCUMENT HASH")
    print("INPUT DOCUMENT")
    doc_name = _prompt_non_empty("Enter Document File")

    print(SUB_LINE)
    print("HASH CALCULATION PROCESS")
    try:
        result = calculate_document_hash(doc_name)
        print(f"Document File  : {_format_rel_path(result['document_path'])}")
        print(f"File Size      : {result['size_bytes']} bytes")
        print(f"Hash Function  : {result['algorithm']}")
        print(f"SHA-256 Digest : {result['digest_hex']}")
        print(f"Process Time   : {result['elapsed_ms']:.3f} ms")
    except (FileNotFoundError, OSError) as exc:
        print(f"Status         : ERROR ({exc})")

    _pause_return()


# =============================================================================
# HANDLER MENU 3: SIGN DOCUMENT
# =============================================================================
def handle_sign_document() -> None:
    """Menu 3: Membuat digital signature dokumen memakai private key (RSA-PSS + SHA-256)."""
    _print_banner("SIGN DOCUMENT")
    print("INPUT SIGNING")
    doc_name = _prompt_non_empty("Enter Document File        ")
    priv_name = _prompt_non_empty("Enter Private Key File     ")
    sig_name = _prompt_non_empty("Enter Signature Output File")

    print(SUB_LINE)
    print("SIGNING PROCESS")
    try:
        result = sign_document(doc_name, priv_name, sig_name)
        print(f"Algorithm      : {result['algorithm']}")
        print(f"Hash Function  : {result['hash_function']}")
        print(f"Document File  : {_format_rel_path(result['document_path'])}")
        print(f"Private Key    : {_format_rel_path(result['private_key_path'])}")
        print(f"Signature File : {_format_rel_path(result['signature_path'])}")
        print(f"Document Hash  : {result['document_hash_hex']}")
        print(f"Signature Size : {result['signature_size_bytes']} bytes")
        print(f"Signature (Hex): {result['signature_preview_hex']}...")
        print(f"Process Time   : {result['elapsed_ms']:.2f} ms")
        print("Status         : SIGNED SUCCESSFULLY")
    except (FileNotFoundError, ValueError, OSError, MissingCryptoLibraryError) as exc:
        print(f"Status         : FAILED ({exc})")

    _pause_return()


# =============================================================================
# HANDLER MENU 4: INTEGRITY TESTING
# =============================================================================
def handle_integrity_testing() -> None:
    """
    Menu 4: Pengujian Integritas Dokumen dan Signature (I1 – I5).
    Sesuai spesifikasi UAS, program langsung meminta input nama file
    tanpa menampilkan pilihan skenario.
    """
    _print_banner("INTEGRITY TESTING")
    print("INPUT TESTING")
    doc_name = _prompt_non_empty("Enter Document File  ")
    sig_name = _prompt_non_empty("Enter Signature File ")
    pub_name = _prompt_non_empty("Enter Public Key File")
    print()
    expected = _prompt_expected_result()

    print(SUB_LINE)
    print("VERIFICATION PROCESS")
    try:
        res = verify_signature(doc_name, sig_name, pub_name)
        test_status = "PASS" if res.actual_result == expected else "FAIL"
        print(f"Algorithm      : {res.algorithm}")
        print(f"Hash Function  : {res.hash_function}")
        print(f"Document SHA256: {res.document_hash_hex[:32]}...")
        print()
        print(f"Expected Result: {expected}")
        print(f"Actual Result  : {res.actual_result}")
        print(f"Test Result    : {test_status}")
    except (FileNotFoundError, ValueError, OSError, MissingCryptoLibraryError) as exc:
        print(f"Verification Error: {exc}")

    _pause_return()


# =============================================================================
# HANDLER MENU 5: AUTHENTICATION TESTING
# =============================================================================
def handle_authentication_testing() -> None:
    """
    Menu 5: Pengujian Autentikasi Penandatangan dan Public Key (A1 – A3).
    Program langsung meminta input nama file tanpa menampilkan pilihan skenario.
    """
    _print_banner("AUTHENTICATION TESTING")
    print("INPUT TESTING")
    doc_name = _prompt_non_empty("Enter Document File  ")
    sig_name = _prompt_non_empty("Enter Signature File ")
    pub_name = _prompt_non_empty("Enter Public Key File")
    print()
    expected = _prompt_expected_result()

    print(SUB_LINE)
    print("VERIFICATION PROCESS")
    try:
        res = verify_signature(doc_name, sig_name, pub_name)
        test_status = "PASS" if res.actual_result == expected else "FAIL"
        print(f"Algorithm      : {res.algorithm}")
        print(f"Hash Function  : {res.hash_function}")
        print(f"Key Fingerprint: {res.public_key_fingerprint[:32]}...")
        print()
        print(f"Expected Result: {expected}")
        print(f"Actual Result  : {res.actual_result}")
        print(f"Test Result    : {test_status}")
    except (FileNotFoundError, ValueError, OSError, MissingCryptoLibraryError) as exc:
        print(f"Verification Error: {exc}")

    _pause_return()


# =============================================================================
# HANDLER MENU 6: NON-REPUDIATION TESTING
# =============================================================================
def handle_non_repudiation_testing() -> None:
    """
    Menu 6: Pengujian Anti-Penyangkalan oleh Auditor Independen (N1 – N3).
    Selain input file, pengguna memasukkan identitas aktor dan 3 asumsi keamanan
    (Signer Denial, Trusted Public Key, Private Key Compromised).
    """
    _print_banner("NON-REPUDIATION TESTING")
    print("INPUT TESTING")
    signer_name = _prompt_non_empty("Enter Signer Name  ")
    receiver_name = _prompt_non_empty("Enter Receiver Name")
    auditor_name = _prompt_non_empty("Enter Auditor Name ")
    print()
    doc_name = _prompt_non_empty("Enter Document File  ")
    sig_name = _prompt_non_empty("Enter Signature File ")
    pub_name = _prompt_non_empty("Enter Public Key File")
    print()
    signer_denial = _prompt_yes_no("Signer Denial [Y/N]          ")
    trusted_pk = _prompt_yes_no("Trusted Public Key [Y/N]     ")
    key_compromised = _prompt_yes_no("Private Key Compromised [Y/N]")
    print()
    expected = _prompt_expected_result()

    print(SUB_LINE)
    print("INDEPENDENT VERIFICATION PROCESS")
    try:
        res = verify_signature(doc_name, sig_name, pub_name)
        test_status = "PASS" if res.actual_result == expected else "FAIL"
        nr_status, nr_lines = evaluate_non_repudiation(
            verification_valid=res.is_valid,
            signer_name=signer_name,
            receiver_name=receiver_name,
            auditor_name=auditor_name,
            signer_denial=signer_denial,
            trusted_public_key=trusted_pk,
            private_key_compromised=key_compromised,
        )

        print(f"Signer Name    : {signer_name}")
        print(f"Receiver Name  : {receiver_name}")
        print(f"Auditor Name   : {auditor_name}")
        print(f"Algorithm      : {res.algorithm}")
        print(f"Hash Function  : {res.hash_function}")
        print()
        print(f"Expected Result: {expected}")
        print(f"Actual Result  : {res.actual_result}")
        print(f"Test Result    : {test_status}")
        print()
        print("Non-Repudiation Analysis:")
        print(nr_status)
        for line in nr_lines:
            print(line)
    except (FileNotFoundError, ValueError, OSError, MissingCryptoLibraryError) as exc:
        print(f"Verification Error: {exc}")

    _pause_return()


# =============================================================================
# PEMERIKSAAN AWAL LINGKUNGAN & DATASET (RAMAH GITHUB PULL)
# =============================================================================
def run_self_check() -> int:
    """Memeriksa kesiapan pustaka kriptografi dan kelengkapan dataset pengujian."""
    print(HEADER_LINE)
    print("ENVIRONMENT & DATASET CHECK".center(LINE_WIDTH))
    print(HEADER_LINE)
    try:
        backend = get_active_backend()
        print(f"Crypto Backend : {backend} (RSA-PSS + SHA-256)")
    except MissingCryptoLibraryError as exc:
        print(f"[ERROR] {exc}")
        return 1

    print(f"Project Root   : {BASE_DIR}")
    print(f"Documents Dir  : {DOCUMENTS_DIR.name}/")
    print(f"Keys Dir       : {KEYS_DIR.name}/")
    print(f"Signatures Dir : {SIGNATURES_DIR.name}/")

    missing = get_missing_dataset_files()
    if missing:
        print(f"\n[!] Ditemukan {len(missing)} file dataset belum tersedia:")
        for item in missing:
            print(f"    - {_format_rel_path(item)}")
        print("Jalankan `python setup_dataset.py` untuk menyiapkan seluruh dataset.")
        return 2

    print("\nStatus Dataset : LENGKAP (M1-M4, SK1/PK1, SK2/PK2, S1-S4 siap)")
    return 0


def _ensure_environment_ready(auto_init: bool = True) -> bool:
    """
    Memastikan pustaka kriptografi terpasang dan dataset simulasi siap pakai.
    Jika file dataset belum lengkap (mis. setelah pull tanpa keys/signatures),
    otomatis membuatnya melalui `setup_dataset.build_dataset()` agar program
    langsung bisa digunakan tanpa error file tidak ditemukan.
    """
    try:
        get_active_backend()
    except MissingCryptoLibraryError as exc:
        print(f"\n[ERROR] {exc}")
        return False

    missing = get_missing_dataset_files()
    if missing:
        if auto_init:
            print(
                f"\n[INFO] Menyiapkan {len(missing)} file dataset simulasi yang belum tersedia..."
            )
            build_dataset(force=False, verbose=True)
        else:
            print(
                f"\n[INFO] {len(missing)} file dataset simulasi belum ditemukan di "
                "documents/, keys/, atau signatures/."
            )
            print("       Jalankan `python setup_dataset.py` atau gunakan Menu 1-3.")
    return True


# =============================================================================
# LOOP UTAMA APLIKASI
# =============================================================================
def main(argv: Optional[list[str]] = None) -> int:
    """Titik masuk utama program Academic Digital Signature System."""
    _configure_console_utf8()

    parser = argparse.ArgumentParser(
        description="Academic Digital Signature System (RSA-PSS 2048-bit + SHA-256)."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Periksa kesiapan pustaka kriptografi dan kelengkapan dataset tanpa membuka menu.",
    )
    parser.add_argument(
        "--no-auto-init",
        action="store_true",
        help="Nonaktifkan inisialisasi otomatis dataset bila file belum lengkap.",
    )
    args = parser.parse_args(argv)

    if args.check:
        return run_self_check()

    if not _ensure_environment_ready(auto_init=not args.no_auto_init):
        return 1

    handlers = {
        "1": handle_generate_key_pair,
        "2": handle_calculate_hash,
        "3": handle_sign_document,
        "4": handle_integrity_testing,
        "5": handle_authentication_testing,
        "6": handle_non_repudiation_testing,
    }

    while True:
        print_main_menu()
        try:
            choice = input("Select menu [1-7]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nKeluar dari Academic Digital Signature System.")
            return 0

        if choice == "7":
            print("\nTerima kasih telah menggunakan Academic Digital Signature System.")
            return 0

        action = handlers.get(choice)
        if action is not None:
            action()
        else:
            print("  [!] Pilihan tidak valid. Masukkan angka 1 sampai 7.")


if __name__ == "__main__":
    raise SystemExit(main())
