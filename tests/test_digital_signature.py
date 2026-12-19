"""
Pengujian Otomatis (Unit & Integration Tests) — Academic Digital Signature System
=================================================================================

Suite pengujian berbasis `unittest` (pustaka standar Python, tanpa dependensi
tambahan) untuk memverifikasi bahwa seluruh fungsi kriptografi, dataset UAS,
dan 11 skenario evaluasi keamanan (I1-I5, A1-A3, N1-N3) berjalan dengan benar
setelah proyek di-clone atau di-pull dari GitHub.

Cara menjalankan:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

# Menambahkan root proyek ke sys.path agar pengujian berjalan dari CWD mana pun.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from crypto_engine import (  # noqa: E402
    DOCUMENTS_DIR,
    KEYS_DIR,
    SIGNATURES_DIR,
    calculate_document_hash,
    evaluate_non_repudiation,
    generate_rsa_key_pair,
    resolve_input_path,
    sign_document,
    verify_signature,
)
from setup_dataset import (  # noqa: E402
    EXPECTED_DOCUMENTS,
    EXPECTED_KEYS,
    EXPECTED_SIGNATURES,
    build_dataset,
)


class TestDigitalSignatureOperations(unittest.TestCase):
    """Menguji operasi dasar Menu 1-3 (KeyGen, Hash SHA-256, Sign & Verify)."""

    def test_keygen_sign_verify_and_tamper_detection_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            priv = tmp_path / "test_private.pem"
            pub = tmp_path / "test_public.pem"
            doc = tmp_path / "doc.txt"
            doc_mod = tmp_path / "doc_mod.txt"
            sig = tmp_path / "doc.sig"

            doc.write_bytes(b"Dokumen akademik simulasi USD\nIPK: 3.25\n")
            doc_mod.write_bytes(b"Dokumen akademik simulasi USD\nIPK: 3.95\n")

            key_info = generate_rsa_key_pair(priv, pub, key_size=2048)
            self.assertEqual(key_info["key_size"], 2048)
            self.assertTrue(priv.is_file())
            self.assertTrue(pub.is_file())

            h1 = calculate_document_hash(doc)["digest_hex"]
            h2 = calculate_document_hash(doc_mod)["digest_hex"]
            self.assertEqual(len(h1), 64)
            self.assertNotEqual(h1, h2)

            sign_info = sign_document(doc, priv, sig)
            self.assertEqual(sign_info["signature_size_bytes"], 256)
            self.assertTrue(sig.is_file())

            # Dokumen asli valid
            ok = verify_signature(doc, sig, pub)
            self.assertTrue(ok.is_valid)
            self.assertEqual(ok.actual_result, "VALID")

            # Dokumen dimodifikasi -> INVALID
            bad_doc = verify_signature(doc_mod, sig, pub)
            self.assertFalse(bad_doc.is_valid)
            self.assertEqual(bad_doc.actual_result, "INVALID")

            # Modifikasi 1 byte pada signature -> INVALID
            sig_mod = tmp_path / "doc_mod.sig"
            raw_sig = bytearray(sig.read_bytes())
            raw_sig[0] ^= 0x01
            sig_mod.write_bytes(bytes(raw_sig))
            bad_sig = verify_signature(doc, sig_mod, pub)
            self.assertFalse(bad_sig.is_valid)
            self.assertEqual(bad_sig.actual_result, "INVALID")

    def test_reject_small_rsa_key_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(ValueError):
                generate_rsa_key_pair(
                    tmp_path / "small_priv.pem",
                    tmp_path / "small_pub.pem",
                    key_size=1024,
                )

    def test_reject_signing_with_public_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(ValueError):
                sign_document(
                    DOCUMENTS_DIR / "surat_akademik.txt",
                    KEYS_DIR / "university_public.pem",
                    tmp_path / "invalid.sig",
                )


class TestUASDatasetAndSecurityMatrix(unittest.TestCase):
    """Menguji seluruh dataset resmi UAS dan 11 skenario keamanan (I1-I5, A1-A3, N1-N3)."""

    @classmethod
    def setUpClass(cls) -> None:
        # Memastikan dataset tersedia bila dijalankan dari checkout bersih.
        build_dataset(force=False, verbose=False)

    def test_dataset_files_exist_and_lf_consistent(self) -> None:
        for name in EXPECTED_DOCUMENTS:
            path = DOCUMENTS_DIR / name
            self.assertTrue(path.is_file(), f"Dokumen tidak ditemukan: {name}")
            self.assertNotIn(b"\r\n", path.read_bytes(), f"{name} harus memakai LF (\\n)")
        for name in EXPECTED_KEYS:
            self.assertTrue((KEYS_DIR / name).is_file(), f"Kunci tidak ditemukan: {name}")
        for name in EXPECTED_SIGNATURES:
            sig_path = SIGNATURES_DIR / name
            self.assertTrue(sig_path.is_file(), f"Signature tidak ditemukan: {name}")
            self.assertEqual(sig_path.stat().st_size, 256)

    def test_integrity_scenarios_I1_to_I5(self) -> None:
        scenarios = [
            ("I1", "surat_akademik.txt", "signature_original.sig", "university_public.pem", "VALID"),
            ("I2", "surat_modified_ipk.txt", "signature_original.sig", "university_public.pem", "INVALID"),
            ("I3", "surat_modified_nama.txt", "signature_original.sig", "university_public.pem", "INVALID"),
            ("I4", "surat_akademik.txt", "signature_modified.sig", "university_public.pem", "INVALID"),
            ("I5", "surat_lain.txt", "signature_original.sig", "university_public.pem", "INVALID"),
        ]
        for sid, doc, sig, pub, expected in scenarios:
            with self.subTest(scenario=sid):
                res = verify_signature(doc, sig, pub)
                self.assertEqual(res.actual_result, expected)

    def test_authentication_scenarios_A1_to_A3(self) -> None:
        scenarios = [
            ("A1", "surat_akademik.txt", "signature_original.sig", "university_public.pem", "VALID"),
            ("A2", "surat_akademik.txt", "signature_original.sig", "other_public.pem", "INVALID"),
            ("A3", "surat_akademik.txt", "signature_other.sig", "university_public.pem", "INVALID"),
        ]
        for sid, doc, sig, pub, expected in scenarios:
            with self.subTest(scenario=sid):
                res = verify_signature(doc, sig, pub)
                self.assertEqual(res.actual_result, expected)

    def test_non_repudiation_scenarios_N1_to_N3(self) -> None:
        # N1: Penyangkalan penandatangan, bukti sah & private key aman -> SUPPORTED
        r1 = verify_signature("surat_akademik.txt", "signature_original.sig", "university_public.pem")
        self.assertEqual(r1.actual_result, "VALID")
        s1, _ = evaluate_non_repudiation(r1.is_valid, "University", "Student", "Independent Auditor", True, True, False)
        self.assertEqual(s1, "SUPPORTED UNDER TRUST ASSUMPTIONS")

        # N2: Bukti dimodifikasi -> INVALID -> NOT SUPPORTED
        r2 = verify_signature("surat_modified_ipk.txt", "signature_original.sig", "university_public.pem")
        self.assertEqual(r2.actual_result, "INVALID")
        s2, _ = evaluate_non_repudiation(r2.is_valid, "University", "Student", "Independent Auditor", True, True, False)
        self.assertEqual(s2, "NOT SUPPORTED (VERIFICATION FAILED)")

        # N3: Private key bocor -> secara kriptografis VALID, tetapi NOT GUARANTEED
        r3 = verify_signature("surat_lain.txt", "signature_compromised.sig", "university_public.pem")
        self.assertEqual(r3.actual_result, "VALID")
        s3, lines3 = evaluate_non_repudiation(
            r3.is_valid, "University", "Student", "Independent Auditor", True, True, True
        )
        self.assertEqual(s3, "NOT GUARANTEED")
        self.assertTrue(any("compromised" in line.lower() for line in lines3))

    def test_non_repudiation_untrusted_public_key(self) -> None:
        r = verify_signature("surat_akademik.txt", "signature_original.sig", "university_public.pem")
        status, _ = evaluate_non_repudiation(r.is_valid, "University", "Student", "Auditor", True, False, False)
        self.assertIn("UNTRUSTED PUBLIC KEY", status)

    def test_portability_from_different_working_directory(self) -> None:
        """Memastikan bare filename tetap ditemukan meski program dijalankan dari folder lain."""
        original_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as other_dir:
            try:
                os.chdir(other_dir)
                resolved = resolve_input_path("surat_akademik.txt", DOCUMENTS_DIR)
                self.assertEqual(resolved, (DOCUMENTS_DIR / "surat_akademik.txt").resolve())

                # Menjalankan CLI dari folder luar menggunakan subprocess
                cli_input = (
                    "4\n"
                    "surat_modified_ipk.txt\n"
                    "signature_original.sig\n"
                    "university_public.pem\n"
                    "INVALID\n"
                    "\n"
                    "7\n"
                )
                proc = subprocess.run(
                    [sys.executable, str(PROJECT_ROOT / "academic_digital_signature.py")],
                    input=cli_input,
                    text=True,
                    capture_output=True,
                    check=True,
                )
                self.assertIn("Expected Result: INVALID", proc.stdout)
                self.assertIn("Actual Result  : INVALID", proc.stdout)
                self.assertIn("Test Result    : PASS", proc.stdout)
            finally:
                os.chdir(original_cwd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
