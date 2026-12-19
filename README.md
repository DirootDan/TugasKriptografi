# Academic Digital Signature System

Prototipe sistem tanda tangan digital untuk dokumen akademik berbasis **RSA-PSS (2048-bit)** dan **SHA-256** (UAS Kriptografi — Program Studi Informatika, Universitas Sanata Dharma).

- **Mahasiswa**: Dimas Rizky Andyanto (NIM: 245314004)
- **Dosen Pengampu**: Dr. Alb. Agung Hadhiatma, M.T.
- **Repositori**: `https://github.com/DirootDan/TugasKriptografi.git`

## Cara Tercepat Menjalankan Setelah `git clone` / `git pull` (1 Perintah)

```bash
git clone https://github.com/DirootDan/TugasKriptografi.git
cd TugasKriptografi
```

**Windows (PowerShell / Command Prompt):**
```powershell
.\run.bat          # Jalankan aplikasi CLI utama (Menu 1-7)
.\run.bat --check  # Cek lingkungan & kelengkapan dataset
.\run.bat --test   # Jalankan seluruh 9 unit test otomatis
```

**macOS / Linux:**
```bash
./run.sh           # Jalankan aplikasi CLI utama (Menu 1-7)
./run.sh --check   # Cek lingkungan & kelengkapan dataset
./run.sh --test    # Jalankan seluruh 9 unit test otomatis
```

> Skrip `run.bat` / `run.sh` otomatis mendeteksi Python, membuat `.venv` lokal serta memasang `requirements.txt` jika pustaka kriptografi belum terpasang (aman terhadap `externally-managed-environment` di macOS/Linux modern), dan otomatis menyiapkan dataset apabila ada file simulasi yang belum tersedia.

## Menjalankan Secara Manual (Opsional)

### Prasyarat
- Python **3.10+** (diuji pada Python 3.12 dan 3.14)

**Windows PowerShell:**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python academic_digital_signature.py
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 academic_digital_signature.py
```

**Atau menggunakan `uv`:**
```bash
uv venv
uv pip install -r requirements.txt
uv run academic_digital_signature.py
```

> **Dukungan Dual-Backend:** Sistem memakai **PyCryptodome** (`pycryptodome`) sebagai backend utama agar konsisten dengan praktikum Kriptografi sebelumnya, serta memiliki fallback otomatis ke pustaka `cryptography` dengan parameter RSA-PSS yang 100% interoperabel (MGF1-SHA256, *salt* 32 byte).

## Fitur & Menu Utama

1. **Generate RSA Key Pair** — Membangkitkan pasangan kunci RSA minimal 2048-bit (format PEM).
2. **Calculate Document Hash** — Menghitung *Message Digest* SHA-256 dokumen secara biner (*streaming* 64 KiB).
3. **Sign Document** — Menandatangani dokumen memakai skema probabilistik **RSA-PSS** (MGF1-SHA256, *salt* 32 byte).
4. **Integrity Testing (I1–I5)** — Menguji deteksi perubahan isi dokumen (IPK, nama), modifikasi 1 byte tanda tangan, dan pemindahan tanda tangan ke dokumen lain.
5. **Authentication Testing (A1–A3)** — Menguji verifikasi keaslian penandatangan terhadap *public key* universitas vs pihak lain.
6. **Non-Repudiation Testing (N1–N3)** — Evaluasi audit independen yang memisahkan validitas matematis RSA-PSS dari asumsi kepercayaan (*trusted public key* dan kerahasiaan *private key*).
7. **Exit** — Keluar dari aplikasi.

Saat diminta nama file pada menu (misalnya `Enter Document File`), cukup ketik nama file polos seperti `surat_akademik.txt`, `signature_original.sig`, dan `university_public.pem` — program otomatis mencarinya pada folder `documents/`, `signatures/`, dan `keys/` dari direktori kerja mana pun.

## Struktur Direktori

```text
.
├── academic_digital_signature.py   # Aplikasi CLI utama (Menu 1–7) + auto-init dataset
├── crypto_engine.py                # Modul inti kriptografi (RSA-PSS + SHA-256)
├── setup_dataset.py                # Generator dataset pengujian (M1–M4, SK/PK, S1–S4)
├── run.bat                         # Launcher satu-perintah Windows
├── run.sh                          # Launcher satu-perintah macOS/Linux
├── documents/                      # Tabel A: File dokumen akademik simulasi (M1–M4)
│   ├── surat_akademik.txt
│   ├── surat_modified_ipk.txt
│   ├── surat_modified_nama.txt
│   └── surat_lain.txt
├── keys/                           # Tabel B: Pasangan kunci RSA-2048 simulasi
│   ├── university_private.pem
│   ├── university_public.pem
│   ├── other_private.pem
│   └── other_public.pem
├── signatures/                     # Tabel C: File digital signature RSA-PSS (S1–S4)
│   ├── signature_original.sig
│   ├── signature_modified.sig
│   ├── signature_other.sig
│   └── signature_compromised.sig
├── tests/
│   └── test_digital_signature.py   # Automated unit & integration tests (unittest)
├── requirements.txt
├── pyproject.toml
├── .gitattributes                  # Proteksi EOL agar hash SHA-256 utuh saat git pull
└── .gitignore
```

## Catatan Portabilitas & Keamanan

1. **Integritas Byte Lintas OS (`.gitattributes`)**: Konversi *line-ending* otomatis Git (`CRLF` ↔ `LF`) pada dokumen bertanda tangan akan mengubah *hash* SHA-256 dan menyebabkan verifikasi gagal. Berkas `.gitattributes` menandai `documents/*.txt` dan `keys/*.pem` sebagai `-text` serta `signatures/*.sig` sebagai `binary` sehingga byte tetap identik di Windows, macOS, dan Linux.
2. **Regenerasi Dataset**: Untuk membuat ulang seluruh dataset pengujian secara bersih kapan saja, jalankan `python setup_dataset.py --force`.
3. **Kunci Simulasi**: File `keys/*.pem` disertakan semata-mata sebagai **kunci simulasi UAS** agar seluruh skenario evaluasi (I1–I5, A1–A3, N1–N3) dapat langsung direproduksi setelah `git pull`. Pada sistem produksi nyata, *private key* tidak boleh disimpan di repositori Git.
