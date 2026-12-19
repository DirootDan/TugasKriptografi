"""
Skrip Persiapan Dataset Pengujian — Academic Digital Signature System
=====================================================================

Tujuan skrip ini:
1. Membentuk seluruh dokumen pendukung pengujian sesuai spesifikasi UAS:
   - Tabel A (Dokumen)   : M1–M4 di folder `documents/`
   - Tabel B (Kunci RSA) : SK1/PK1 & SK2/PK2 di folder `keys/`
   - Tabel C (Signature) : S1–S4 di folder `signatures/`
2. Menjamin proyek tetap berjalan mulus ketika seseorang melakukan `git pull`
   atau `git clone` dari GitHub (termasuk bila ingin meregenerasi ulang seluruh
   dataset pengujian secara bersih dengan opsi `--force`).

Catatan Konsistensi Lintas OS:
- Seluruh file dokumen ditulis dengan encoding UTF-8 dan akhiran baris LF (`\\n`)
  secara eksplisit agar nilai hash SHA-256 selalu identik di Windows, macOS,
  dan Linux.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict, List

from crypto_engine import (
    DOCUMENTS_DIR,
    KEYS_DIR,
    SIGNATURES_DIR,
    calculate_document_hash,
    generate_rsa_key_pair,
    sign_document,
)

# =============================================================================
# DEFINISI ISI DOKUMEN SIMULASI (M1 – M4)
# =============================================================================
# Dokumen M1 mengacu langsung pada file referensi UAS:
# `Surat_Keterangan_Akademik_USD_Simulasi (1).docx`
M1_SURAT_AKADEMIK = (
    "DOKUMEN SIMULASI \u2022 BUKAN SURAT RESMI\n"
    "UNIVERSITAS SANATA DHARMA\n"
    "BIRO ADMINISTRASI AKADEMIK\n"
    "YOGYAKARTA\n"
    "\n"
    "SURAT KETERANGAN AKADEMIK\n"
    "Nomor: 001/BAA/USD/XII/2026 (Simulasi)\n"
    "\n"
    "Yang bertanda tangan di bawah ini, Kepala Biro Administrasi Akademik "
    "Universitas Sanata Dharma, menerangkan bahwa:\n"
    "\n"
    "Nama                              : Andi Pratama\n"
    "Nomor Induk Mahasiswa             : 245314001\n"
    "Program Studi                     : Informatika\n"
    "Fakultas                          : Sains dan Teknologi\n"
    "Jenjang Pendidikan                : Sarjana (S1)\n"
    "Tahun Masuk                       : 2024\n"
    "Semester                          : 5\n"
    "Indeks Prestasi Kumulatif (IPK)   : 3.25\n"
    "Status Akademik                   : Aktif\n"
    "\n"
    "Berdasarkan data Sistem Informasi Akademik, mahasiswa yang bersangkutan "
    "benar-benar tercatat sebagai mahasiswa Universitas Sanata Dharma dan "
    "berstatus aktif pada semester gasal tahun akademik 2026/2027.\n"
    "\n"
    "Demikian surat keterangan ini dibuat untuk dapat dipergunakan sebagaimana mestinya.\n"
    "\n"
    "Yogyakarta, 7 Desember 2026\n"
    "Kepala Biro Administrasi Akademik\n"
    "Universitas Sanata Dharma\n"
    "\n"
    "(Ditandatangani secara digital dalam simulasi)\n"
)

# M2: Modifikasi IPK dari 3.25 menjadi 3.95 (hanya 2 digit berubah dari M1)
M2_SURAT_MODIFIED_IPK = M1_SURAT_AKADEMIK.replace("3.25", "3.95", 1)

# M3: Modifikasi nama mahasiswa (Andi Pratama -> Budi Santoso)
M3_SURAT_MODIFIED_NAMA = M1_SURAT_AKADEMIK.replace("Andi Pratama", "Budi Santoso", 1)

# M4: Dokumen akademik lain yang berbeda sepenuhnya dari M1
M4_SURAT_LAIN = (
    "DOKUMEN SIMULASI \u2022 BUKAN SURAT RESMI\n"
    "UNIVERSITAS SANATA DHARMA\n"
    "BIRO ADMINISTRASI AKADEMIK\n"
    "YOGYAKARTA\n"
    "\n"
    "SURAT KETERANGAN REKOMENDASI BEASISWA\n"
    "Nomor: 002/BAA/USD/XII/2026 (Simulasi)\n"
    "\n"
    "Yang bertanda tangan di bawah ini, Kepala Biro Administrasi Akademik "
    "Universitas Sanata Dharma, memberikan rekomendasi akademik kepada:\n"
    "\n"
    "Nama                              : Siti Rahmawati\n"
    "Nomor Induk Mahasiswa             : 245314015\n"
    "Program Studi                     : Informatika\n"
    "Fakultas                          : Sains dan Teknologi\n"
    "Jenjang Pendidikan                : Sarjana (S1)\n"
    "Tahun Masuk                       : 2024\n"
    "Semester                          : 5\n"
    "Indeks Prestasi Kumulatif (IPK)   : 3.82\n"
    "Status Akademik                   : Aktif\n"
    "\n"
    "Mahasiswa tersebut dinilai memenuhi syarat prestasi akademik untuk "
    "mengikuti seleksi beasiswa semester gasal tahun akademik 2026/2027.\n"
    "\n"
    "Demikian surat rekomendasi ini dibuat untuk digunakan sebagaimana mestinya.\n"
    "\n"
    "Yogyakarta, 10 Desember 2026\n"
    "Kepala Biro Administrasi Akademik\n"
    "Universitas Sanata Dharma\n"
    "\n"
    "(Ditandatangani secara digital dalam simulasi)\n"
)

EXPECTED_DOCUMENTS: Dict[str, str] = {
    "surat_akademik.txt": M1_SURAT_AKADEMIK,
    "surat_modified_ipk.txt": M2_SURAT_MODIFIED_IPK,
    "surat_modified_nama.txt": M3_SURAT_MODIFIED_NAMA,
    "surat_lain.txt": M4_SURAT_LAIN,
}

EXPECTED_KEYS: List[str] = [
    "university_private.pem",
    "university_public.pem",
    "other_private.pem",
    "other_public.pem",
]

EXPECTED_SIGNATURES: List[str] = [
    "signature_original.sig",
    "signature_modified.sig",
    "signature_other.sig",
    "signature_compromised.sig",
]


def get_missing_dataset_files() -> List[Path]:
    """Mengembalikan daftar file dataset wajib UAS yang belum ada di disk."""
    missing: List[Path] = []
    for name in EXPECTED_DOCUMENTS:
        path = DOCUMENTS_DIR / name
        if not path.is_file():
            missing.append(path)
    for name in EXPECTED_KEYS:
        path = KEYS_DIR / name
        if not path.is_file():
            missing.append(path)
    for name in EXPECTED_SIGNATURES:
        path = SIGNATURES_DIR / name
        if not path.is_file():
            missing.append(path)
    return missing


def build_dataset(force: bool = False, verbose: bool = True) -> Dict[str, object]:
    """
    Membuat seluruh file pengujian UAS (`M1-M4`, `SK1/PK1`, `SK2/PK2`, `S1-S4`).

    - Jika `force=False`: hanya membuat bagian yang belum lengkap (aman untuk data
      eksisting agar signature tidak berubah tanpa sengaja).
    - Jika `force=True`: membuat ulang seluruh dokumen, pasangan kunci RSA-2048,
      dan keempat file signature dari awal secara konsisten.
    """
    DOCUMENTS_DIR.mkdir(parents=True, exist_ok=True)
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    SIGNATURES_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Membuat file dokumen M1 - M4 dengan UTF-8 dan LF konsisten
    docs_written = False
    for filename, content in EXPECTED_DOCUMENTS.items():
        target = DOCUMENTS_DIR / filename
        if force or not target.is_file():
            target.write_bytes(content.encode("utf-8"))
            docs_written = True

    # 2. Membangkitkan pasangan kunci universitas (SK1/PK1) dan pihak lain (SK2/PK2)
    keys_regenerated = False
    uni_priv = KEYS_DIR / "university_private.pem"
    uni_pub = KEYS_DIR / "university_public.pem"
    if force or not (uni_priv.is_file() and uni_pub.is_file()):
        generate_rsa_key_pair(uni_priv, uni_pub, key_size=2048, overwrite=True)
        keys_regenerated = True

    other_priv = KEYS_DIR / "other_private.pem"
    other_pub = KEYS_DIR / "other_public.pem"
    if force or not (other_priv.is_file() and other_pub.is_file()):
        generate_rsa_key_pair(other_priv, other_pub, key_size=2048, overwrite=True)
        keys_regenerated = True

    # 3. Membuat 4 file digital signature (S1 - S4)
    # Jika dokumen atau kunci baru dibuat ulang, seluruh signature wajib diregenerasi
    # agar tetap konsisten terhadap dokumen dan kunci aktif.
    must_resign = force or docs_written or keys_regenerated

    sig_orig = SIGNATURES_DIR / "signature_original.sig"
    sig_mod = SIGNATURES_DIR / "signature_modified.sig"
    sig_other = SIGNATURES_DIR / "signature_other.sig"
    sig_comp = SIGNATURES_DIR / "signature_compromised.sig"

    # S1: Signing M1 menggunakan SK1
    if must_resign or not sig_orig.is_file():
        sign_document(DOCUMENTS_DIR / "surat_akademik.txt", uni_priv, sig_orig)

    # S2: Modifikasi tepat 1 byte pada S1 (membalik 1 bit pada offset 0 dengan XOR 0x01)
    if must_resign or not sig_mod.is_file():
        sig_bytes = bytearray(sig_orig.read_bytes())
        sig_bytes[0] ^= 0x01
        sig_mod.write_bytes(bytes(sig_bytes))

    # S3: Signing M1 menggunakan SK2 (private key pihak lain)
    if must_resign or not sig_other.is_file():
        sign_document(DOCUMENTS_DIR / "surat_akademik.txt", other_priv, sig_other)

    # S4: Signing M4 menggunakan SK1 yang disimulasikan bocor ke pihak lain
    if must_resign or not sig_comp.is_file():
        sign_document(DOCUMENTS_DIR / "surat_lain.txt", uni_priv, sig_comp)

    summary = {
        "documents": {
            name: calculate_document_hash(DOCUMENTS_DIR / name)
            for name in EXPECTED_DOCUMENTS
        },
        "keys": {
            name: (KEYS_DIR / name).stat().st_size for name in EXPECTED_KEYS
        },
        "signatures": {
            name: (SIGNATURES_DIR / name).stat().st_size for name in EXPECTED_SIGNATURES
        },
    }

    if verbose:
        print("=" * 68)
        print("PERSIAPAN DATASET PENGUJIAN ACADEMIC DIGITAL SIGNATURE SYSTEM")
        print("=" * 68)
        print("[1] Dokumen Pengujian (folder: documents/):")
        for doc_id, name in zip(("M1", "M2", "M3", "M4"), EXPECTED_DOCUMENTS):
            info = summary["documents"][name]
            print(
                f"    {doc_id} | {name:<25} | {info['size_bytes']:>4} B | "
                f"SHA-256: {info['digest_hex'][:24]}..."
            )
        print("\n[2] Pasangan Kunci RSA-2048 (folder: keys/):")
        for key_id, name in zip(("SK1", "PK1", "SK2", "PK2"), EXPECTED_KEYS):
            print(f"    {key_id:<3} | {name:<25} | {summary['keys'][name]:>4} B")
        print("\n[3] File Digital Signature RSA-PSS (folder: signatures/):")
        for sig_id, name in zip(("S1", "S2", "S3", "S4"), EXPECTED_SIGNATURES):
            print(f"    {sig_id:<3} | {name:<25} | {summary['signatures'][name]:>4} B")
        print("=" * 68)
        print("Status: Seluruh dataset pengujian siap digunakan.")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Menyiapkan dataset pengujian UAS Academic Digital Signature System."
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Buat ulang seluruh file dokumen, pasangan kunci RSA-2048, dan signature.",
    )
    args = parser.parse_args()
    build_dataset(force=args.force, verbose=True)


if __name__ == "__main__":
    main()
