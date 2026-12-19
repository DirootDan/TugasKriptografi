"""
Modul Inti Kriptografi — Academic Digital Signature System
==========================================================

Modul ini memisahkan seluruh logika kriptografi dari antarmuka CLI agar:
1. Mudah diuji secara otomatis (unit testing) tanpa bergantung pada input terminal.
2. Dapat digunakan ulang oleh skrip persiapan dataset maupun antarmuka lain.
3. Konsisten lintas platform (Windows, macOS, Linux) setelah proyek di-pull dari GitHub.

Konsep Kriptografi yang Diterapkan (mengacu bahan kuliah Tanda-Tangan Digital):
-------------------------------------------------------------------------------
1. Fungsi Hash Kriptografis (SHA-256):
   - Mengubah dokumen akademik berukuran sembarang menjadi ringkasan pesan
     (Message Digest / MD) berukuran tetap 256 bit (32 byte / 64 karakter hex).
   - Bersifat satu arah (pre-image resistant), tahan tumbukan (collision resistant),
     dan memiliki efek avalanche: perubahan 1 karakter saja (mis. IPK 3.25 -> 3.95)
     mengubah seluruh pola bit hash secara drastis.

2. Kriptografi Kunci Publik RSA (2048-bit) dengan Skema RSA-PSS:
   - Penandatanganan (Signing):
     Signer menghitung MD = SHA-256(Message), lalu menandatangani MD memakai
     Private Key (SK) dengan padding probabilistik RSA-PSS (MGF1-SHA256,
     panjang salt 32 byte) untuk menghasilkan Digital Signature (256 byte).
   - Verifikasi (Verifying):
     Verifier menghitung ulang MD' = SHA-256(Message) dan memverifikasi Signature
     memakai Public Key (PK) penandatangan. Jika cocok -> VALID; jika ada perubahan
     pada dokumen, signature, atau kunci -> INVALID.

3. Evaluasi Tiga Aspek Keamanan Digital Signature:
   - Integrity       : Membuktikan dokumen dan signature tidak berubah sejak ditandatangani.
   - Authentication  : Membuktikan tanda tangan berasal dari pemegang private key
                       pasangan public key yang sah.
   - Non-Repudiation : Memberikan bukti yang dapat diverifikasi auditor independen
                       untuk menolak penyangkalan penandatangan, dengan syarat asumsi
                       kepercayaan terpenuhi (public key tepercaya & private key tidak bocor).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import time
from typing import Dict, List, Optional, Tuple

# =============================================================================
# KONSTANTA DIREKTORI PROYEK (RELATIF TERHADAP LOKASI FILE INI)
# =============================================================================
# Menggunakan Path(__file__).resolve().parent agar aplikasi tetap menemukan
# folder documents/, keys/, dan signatures/ dari direktori kerja mana pun
# setelah di-clone atau di-pull dari GitHub.
BASE_DIR: Path = Path(__file__).resolve().parent
DOCUMENTS_DIR: Path = BASE_DIR / "documents"
KEYS_DIR: Path = BASE_DIR / "keys"
SIGNATURES_DIR: Path = BASE_DIR / "signatures"

# Standar parameter algoritma sesuai spesifikasi UAS dan praktik aman RSA modern.
DEFAULT_RSA_BITS: int = 2048
MIN_RSA_BITS: int = 2048
PSS_SALT_BYTES: int = 32  # Sama dengan ukuran digest SHA-256 (32 byte / 256 bit)
HASH_CHUNK_SIZE: int = 65536  # 64 KiB untuk pembacaan streaming file biner


# =============================================================================
# DETEKSI BACKEND KRIPTOGRAFI (PyCryptodome UTAMA + cryptography FALLBACK)
# =============================================================================
# Praktikum Kriptografi sebelumnya menggunakan PyCryptodome. Untuk ketahanan
# ekstra saat seseorang melakukan pull dari GitHub, modul ini juga mendukung
# fallback otomatis ke pustaka `cryptography` dengan parameter RSA-PSS yang
# 100% interoperabel (MGF1-SHA256, salt_length = 32 byte).
class MissingCryptoLibraryError(RuntimeError):
    """Error yang muncul jika belum ada pustaka kriptografi RSA terpasang."""


_BACKEND_NAME: Optional[str] = None

try:
    from Crypto.Hash import SHA256 as _PyCryptoSHA256
    from Crypto.PublicKey import RSA as _PyCryptoRSA
    from Crypto.Signature import pss as _PyCryptoPSS

    _BACKEND_NAME = "pycryptodome"
except ImportError:
    try:
        from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
        from cryptography.hazmat.primitives import hashes as _CryptoHashes
        from cryptography.hazmat.primitives import serialization as _CryptoSerialization
        from cryptography.hazmat.primitives.asymmetric import padding as _CryptoPadding
        from cryptography.hazmat.primitives.asymmetric import rsa as _CryptoRSA

        _BACKEND_NAME = "cryptography"
    except ImportError:
        _BACKEND_NAME = None


def get_active_backend() -> str:
    """Mengembalikan nama backend kriptografi aktif atau memunculkan panduan instalasi."""
    if _BACKEND_NAME is None:
        raise MissingCryptoLibraryError(
            "Pustaka kriptografi tidak ditemukan.\n"
            "Silakan pasang dependensi proyek terlebih dahulu:\n"
            "  pip install -r requirements.txt\n"
            "atau jika menggunakan uv:\n"
            "  uv pip install -r requirements.txt"
        )
    return _BACKEND_NAME


# =============================================================================
# STRUKTUR DATA HASIL VERIFIKASI
# =============================================================================
@dataclass(frozen=True)
class VerificationResult:
    """Menyimpan hasil proses verifikasi tanda tangan digital secara terstruktur."""

    is_valid: bool
    actual_result: str
    algorithm: str
    hash_function: str
    document_path: Path
    signature_path: Path
    public_key_path: Path
    document_hash_hex: str
    public_key_fingerprint: str
    detail: str
    elapsed_ms: float
    backend: str


# =============================================================================
# FUNGSI BANTUAN RESOLUSI PATH LINTAS PLATFORM
# =============================================================================
def _clean_user_path(raw_path: str | Path) -> str:
    """Membersihkan spasi dan tanda kutip yang sering terbawa saat pengguna menempel path."""
    text = str(raw_path).strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1].strip()
    return text


def resolve_input_path(user_path: str | Path, default_dir: Optional[Path] = None) -> Path:
    """
    Mencari file input secara fleksibel agar pengguna cukup mengetik nama file
    (mis. `surat_akademik.txt`) maupun path lengkap (mis. `documents/surat_akademik.txt`).

    Urutan pencarian:
    1. Path sesuai input pengguna (relatif terhadap direktori kerja saat ini atau absolut).
    2. Relatif terhadap direktori root proyek (`BASE_DIR`).
    3. Di dalam direktori standar kategori file (`documents/`, `keys/`, atau `signatures/`).
    4. Pencarian cadangan pada ketiga folder dataset jika pengguna menempatkan file di sana.
    """
    cleaned = _clean_user_path(user_path)
    if not cleaned:
        raise FileNotFoundError("Nama file tidak boleh kosong.")

    candidate = Path(cleaned)
    search_order: List[Path] = [candidate]

    if not candidate.is_absolute():
        search_order.append(BASE_DIR / candidate)
        if default_dir is not None:
            search_order.append(default_dir / candidate)
        for folder in (DOCUMENTS_DIR, KEYS_DIR, SIGNATURES_DIR):
            if folder != default_dir:
                search_order.append(folder / candidate)

    for path in search_order:
        if path.is_file():
            return path.resolve()

    hint = f" (folder default: {default_dir.name}/)" if default_dir is not None else ""
    raise FileNotFoundError(f"File tidak ditemukan: '{cleaned}'{hint}")


def resolve_output_path(user_path: str | Path, default_dir: Optional[Path] = None) -> Path:
    """
    Menentukan lokasi penyimpanan file output.
    Jika pengguna hanya memasukkan nama file tanpa direktori (mis. `university_private.pem`),
    file otomatis diarahkan ke folder standar (`keys/`, `signatures/`, atau `documents/`).
    """
    cleaned = _clean_user_path(user_path)
    if not cleaned:
        raise ValueError("Nama file output tidak boleh kosong.")

    candidate = Path(cleaned)
    if not candidate.is_absolute() and candidate.parent == Path(".") and default_dir is not None:
        target = default_dir / candidate
    else:
        target = candidate if candidate.is_absolute() else (BASE_DIR / candidate)

    target.parent.mkdir(parents=True, exist_ok=True)
    return target.resolve()


# =============================================================================
# OPERASI 1: PEMBANGKITAN PASANGAN KUNCI RSA (MENU 1)
# =============================================================================
def generate_rsa_key_pair(
    private_key_path: str | Path,
    public_key_path: str | Path,
    key_size: int = DEFAULT_RSA_BITS,
    overwrite: bool = True,
) -> Dict[str, object]:
    """
    Membangkitkan pasangan kunci RSA (Private Key & Public Key) dalam format PEM.

    Mengapa 2048-bit?
    - Pada praktikum RSA sebelumnya telah dibuktikan bahwa modulus kecil mudah
      difaktorkan komputer biasa dalam milidetik.
    - Ukuran kunci 2048-bit merupakan standar minimum aman modern untuk tanda tangan digital.

    Parameter:
    - private_key_path : Nama/lokasi file output private key (.pem).
    - public_key_path  : Nama/lokasi file output public key (.pem).
    - key_size         : Panjang modulus RSA dalam bit (minimal 2048).
    - overwrite        : Menimpa file jika sudah ada (default True).
    """
    backend = get_active_backend()

    if key_size < MIN_RSA_BITS:
        raise ValueError(
            f"Ukuran kunci minimal {MIN_RSA_BITS} bit demi keamanan (diberikan: {key_size})."
        )

    priv_target = resolve_output_path(private_key_path, KEYS_DIR)
    pub_target = resolve_output_path(public_key_path, KEYS_DIR)

    if priv_target == pub_target:
        raise ValueError("File private key dan public key tidak boleh memiliki lokasi yang sama.")

    if not overwrite:
        for target in (priv_target, pub_target):
            if target.exists():
                raise FileExistsError(f"File sudah ada: {target}")

    t0 = time.perf_counter()

    if backend == "pycryptodome":
        key = _PyCryptoRSA.generate(key_size)
        private_pem = key.export_key(format="PEM")
        public_pem = key.publickey().export_key(format="PEM")
    else:
        key = _CryptoRSA.generate_private_key(public_exponent=65537, key_size=key_size)
        private_pem = key.private_bytes(
            encoding=_CryptoSerialization.Encoding.PEM,
            format=_CryptoSerialization.PrivateFormat.PKCS8,
            encryption_algorithm=_CryptoSerialization.NoEncryption(),
        )
        public_pem = key.public_key().public_bytes(
            encoding=_CryptoSerialization.Encoding.PEM,
            format=_CryptoSerialization.PublicFormat.SubjectPublicKeyInfo,
        )

    # Normalisasi akhir baris LF agar konsisten di seluruh OS.
    private_pem = private_pem.replace(b"\r\n", b"\n")
    public_pem = public_pem.replace(b"\r\n", b"\n")
    if not private_pem.endswith(b"\n"):
        private_pem += b"\n"
    if not public_pem.endswith(b"\n"):
        public_pem += b"\n"

    priv_target.write_bytes(private_pem)
    pub_target.write_bytes(public_pem)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    fingerprint = hashlib.sha256(public_pem).hexdigest()

    return {
        "algorithm": "RSA",
        "key_size": key_size,
        "private_key_path": priv_target,
        "public_key_path": pub_target,
        "public_key_fingerprint": fingerprint,
        "elapsed_ms": elapsed_ms,
        "backend": backend,
    }


# =============================================================================
# OPERASI 2: PERHITUNGAN HASH DOKUMEN SHA-256 (MENU 2)
# =============================================================================
def calculate_document_hash(document_path: str | Path) -> Dict[str, object]:
    """
    Menghitung nilai hash SHA-256 (Message Digest) dari file dokumen dalam mode biner.

    Mengapa mode biner (`rb`) dan pembacaan per blok (chunk)?
    - Mode biner memastikan tidak ada konversi karakter atau newline oleh OS yang
      dapat mengubah byte asli dokumen.
    - Pembacaan bertahap 64 KiB aman untuk dokumen kecil maupun besar.
    """
    resolved = resolve_input_path(document_path, DOCUMENTS_DIR)
    t0 = time.perf_counter()

    hasher = hashlib.sha256()
    with resolved.open("rb") as fh:
        for chunk in iter(lambda: fh.read(HASH_CHUNK_SIZE), b""):
            hasher.update(chunk)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "document_path": resolved,
        "size_bytes": resolved.stat().st_size,
        "algorithm": "SHA-256",
        "digest_hex": hasher.hexdigest(),
        "elapsed_ms": elapsed_ms,
    }


def get_public_key_fingerprint(public_key_path: str | Path) -> str:
    """Menghitung sidik jari SHA-256 dari file public key PEM untuk memudahkan identifikasi kunci."""
    resolved = resolve_input_path(public_key_path, KEYS_DIR)
    content = resolved.read_bytes().replace(b"\r\n", b"\n").strip()
    return hashlib.sha256(content).hexdigest()


# =============================================================================
# OPERASI 3: PENANDATANGANAN DOKUMEN RSA-PSS + SHA-256 (MENU 3)
# =============================================================================
def sign_document(
    document_path: str | Path,
    private_key_path: str | Path,
    signature_output_path: str | Path,
) -> Dict[str, object]:
    """
    Menandatangani dokumen digital menggunakan algoritma RSA-PSS dan hash SHA-256.

    Alur kerja (sisi Signer):
    1. Membaca isi dokumen sebagai byte mentah.
    2. Menghitung Message Digest (MD) menggunakan SHA-256.
    3. Memuat Private Key penandatangan dari file PEM dan memvalidasi bahwa
       kunci tersebut benar-benar memiliki komponen privat.
    4. Menjalankan proses signing RSA-PSS (MGF1-SHA256, salt acak 32 byte).
       Karena memakai salt acak, setiap pemanggilan sign pada dokumen yang sama
       menghasilkan signature berbeda namun semuanya tetap valid saat diverifikasi.
    5. Menyimpan hasil signature biner ke file `.sig`.
    """
    backend = get_active_backend()

    doc_resolved = resolve_input_path(document_path, DOCUMENTS_DIR)
    key_resolved = resolve_input_path(private_key_path, KEYS_DIR)
    sig_target = resolve_output_path(signature_output_path, SIGNATURES_DIR)

    data = doc_resolved.read_bytes()
    doc_hash_hex = hashlib.sha256(data).hexdigest()
    key_bytes = key_resolved.read_bytes()

    t0 = time.perf_counter()

    if backend == "pycryptodome":
        try:
            private_key = _PyCryptoRSA.import_key(key_bytes)
        except (ValueError, IndexError, TypeError) as exc:
            raise ValueError(f"File private key PEM tidak valid: {key_resolved.name}") from exc

        if not private_key.has_private():
            raise ValueError(
                f"File '{key_resolved.name}' adalah public key, bukan private key. "
                "Proses signing wajib menggunakan private key."
            )

        digest = _PyCryptoSHA256.new(data)
        signer = _PyCryptoPSS.new(private_key, salt_bytes=PSS_SALT_BYTES)
        signature = signer.sign(digest)
    else:
        try:
            private_key = _CryptoSerialization.load_pem_private_key(key_bytes, password=None)
        except (ValueError, TypeError) as exc:
            raise ValueError(
                f"File private key PEM tidak valid atau bukan private key: {key_resolved.name}"
            ) from exc

        signature = private_key.sign(
            data,
            _CryptoPadding.PSS(
                mgf=_CryptoPadding.MGF1(_CryptoHashes.SHA256()),
                salt_length=PSS_SALT_BYTES,
            ),
            _CryptoHashes.SHA256(),
        )

    sig_target.write_bytes(signature)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "algorithm": "RSA-PSS",
        "hash_function": "SHA-256",
        "document_path": doc_resolved,
        "private_key_path": key_resolved,
        "signature_path": sig_target,
        "document_hash_hex": doc_hash_hex,
        "signature_size_bytes": len(signature),
        "signature_preview_hex": signature[:32].hex(),
        "elapsed_ms": elapsed_ms,
        "backend": backend,
    }


# =============================================================================
# OPERASI 4–6 (INTI VERIFIKASI): VERIFIKASI DIGITAL SIGNATURE
# =============================================================================
def verify_signature(
    document_path: str | Path,
    signature_path: str | Path,
    public_key_path: str | Path,
) -> VerificationResult:
    """
    Memverifikasi keaslian dan integritas dokumen menggunakan Public Key penandatangan.

    Alur kerja (sisi Verifier):
    1. Membaca dokumen sebagai byte mentah lalu menghitung hash ulang MD' = SHA-256(Message).
    2. Membaca byte tanda tangan digital dari file `.sig`.
    3. Memuat Public Key dari file PEM.
    4. Memverifikasi signature terhadap MD' dengan skema RSA-PSS (MGF1-SHA256, salt 32 byte).
       - Jika sesuai secara matematis -> `VALID`.
       - Jika dokumen berubah, signature rusak/dimodifikasi, atau public key tidak
         berpasangan dengan private key pembuat signature -> `INVALID`.
    """
    backend = get_active_backend()

    doc_resolved = resolve_input_path(document_path, DOCUMENTS_DIR)
    sig_resolved = resolve_input_path(signature_path, SIGNATURES_DIR)
    key_resolved = resolve_input_path(public_key_path, KEYS_DIR)

    data = doc_resolved.read_bytes()
    signature = sig_resolved.read_bytes()
    key_bytes = key_resolved.read_bytes()

    doc_hash_hex = hashlib.sha256(data).hexdigest()
    key_fingerprint = hashlib.sha256(key_bytes.replace(b"\r\n", b"\n").strip()).hexdigest()

    t0 = time.perf_counter()
    is_valid = False
    detail = ""

    if backend == "pycryptodome":
        try:
            loaded_key = _PyCryptoRSA.import_key(key_bytes)
            public_key = loaded_key.publickey()
        except (ValueError, IndexError, TypeError) as exc:
            raise ValueError(f"File public key PEM tidak valid: {key_resolved.name}") from exc

        digest = _PyCryptoSHA256.new(data)
        verifier = _PyCryptoPSS.new(public_key, salt_bytes=PSS_SALT_BYTES)
        try:
            verifier.verify(digest, signature)
            is_valid = True
            detail = "Signature cocok dengan hash SHA-256 dokumen dan public key."
        except (ValueError, TypeError):
            is_valid = False
            detail = "Verifikasi RSA-PSS gagal (dokumen/signature berubah atau kunci tidak cocok)."
    else:
        try:
            public_key = _CryptoSerialization.load_pem_public_key(key_bytes)
        except (ValueError, TypeError):
            # Jika pengguna tidak sengaja memasukkan PEM private key, ambil public key-nya.
            try:
                priv_tmp = _CryptoSerialization.load_pem_private_key(key_bytes, password=None)
                public_key = priv_tmp.public_key()
            except (ValueError, TypeError) as exc:
                raise ValueError(f"File public key PEM tidak valid: {key_resolved.name}") from exc

        try:
            public_key.verify(
                signature,
                data,
                _CryptoPadding.PSS(
                    mgf=_CryptoPadding.MGF1(_CryptoHashes.SHA256()),
                    salt_length=PSS_SALT_BYTES,
                ),
                _CryptoHashes.SHA256(),
            )
            is_valid = True
            detail = "Signature cocok dengan hash SHA-256 dokumen dan public key."
        except (_CryptoInvalidSignature, ValueError, TypeError):
            is_valid = False
            detail = "Verifikasi RSA-PSS gagal (dokumen/signature berubah atau kunci tidak cocok)."

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return VerificationResult(
        is_valid=is_valid,
        actual_result="VALID" if is_valid else "INVALID",
        algorithm="RSA-PSS",
        hash_function="SHA-256",
        document_path=doc_resolved,
        signature_path=sig_resolved,
        public_key_path=key_resolved,
        document_hash_hex=doc_hash_hex,
        public_key_fingerprint=key_fingerprint,
        detail=detail,
        elapsed_ms=elapsed_ms,
        backend=backend,
    )


# =============================================================================
# EVALUASI LOGIKA NON-REPUDIATION (MENU 6)
# =============================================================================
def evaluate_non_repudiation(
    verification_valid: bool,
    signer_name: str,
    receiver_name: str,
    auditor_name: str,
    signer_denial: bool,
    trusted_public_key: bool,
    private_key_compromised: bool,
) -> Tuple[str, List[str]]:
    """
    Mengevaluasi status anti-penyangkalan (non-repudiation) berdasarkan:
    1. Hasil verifikasi kriptografis RSA-PSS (`verification_valid`).
    2. Kondisi asumsi kepercayaan skenario pengujian (bukan parameter algoritma RSA-PSS):
       - `signer_denial`           : Apakah penandatangan menyangkal?
       - `trusted_public_key`      : Apakah kepemilikan public key dapat dipercaya (mis. via PKI)?
       - `private_key_compromised` : Apakah private key mengalami kebocoran?

    Mengembalikan tuple `(status_ringkas, daftar_baris_penjelasan)`.
    """
    signer_label = signer_name.strip() or "claimed signer"
    auditor_label = auditor_name.strip() or "independent auditor"
    receiver_label = receiver_name.strip() or "receiver"

    if not verification_valid:
        return (
            "NOT SUPPORTED (VERIFICATION FAILED)",
            [
                "The digital signature verification failed (INVALID).",
                f"Evidence presented by {receiver_label} to {auditor_label} does not match",
                f"the claimed {signer_label} public key or has been modified.",
                "Non-repudiation cannot be established from invalid evidence.",
            ],
        )

    if private_key_compromised:
        return (
            "NOT GUARANTEED",
            [
                "WARNING: The signature is valid, but the",
                "private key has been compromised.",
                "The actual signer cannot be established",
                "from the signature alone.",
            ],
        )

    if not trusted_public_key:
        return (
            "NOT GUARANTEED (UNTRUSTED PUBLIC KEY)",
            [
                "WARNING: The signature is cryptographically valid,",
                "but the ownership of the public key is NOT trusted.",
                f"{auditor_label} cannot reliably bind this key to {signer_label}",
                "without a trusted certificate or PKI validation.",
            ],
        )

    if signer_denial:
        return (
            "SUPPORTED UNDER TRUST ASSUMPTIONS",
            [
                "The digital signature provides",
                "independently verifiable evidence",
                f"associated with the {signer_label} key.",
                f"Denial by {signer_label} is refuted under valid trust assumptions.",
            ],
        )

    return (
        "SUPPORTED UNDER TRUST ASSUMPTIONS (NO DISPUTE)",
        [
            "The digital signature is valid and verified",
            f"against the trusted {signer_label} public key.",
            "No signer denial occurred during this audit.",
        ],
    )
