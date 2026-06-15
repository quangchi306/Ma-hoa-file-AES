from __future__ import annotations

import filecmp
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from core.aes_engine import (
    BLOCK_MODES,
    BLOCK_SIZE,
    InvalidPaddingError,
    decrypt_bytes,
    encrypt_bytes,
    generate_random_key,
    parse_user_key,
    unpad_pkcs7,
)
from core.file_format import HEADER_STRUCT, FileHeader, parse_header
from core.file_processor import (
    decrypt_file,
    encrypt_file,
    inspect_encrypted_file,
    suggest_decrypted_output_path,
    suggest_encrypted_output_path,
)
from core.key_manager import AuthenticationError, load_protected_key, save_protected_key

ALL_MODES = ("ECB", "CBC", "CFB", "OFB")
ALL_KEY_SIZES = (128, 192, 256)
EDGE_SIZES = (0, 1, 15, 16, 17, 64, 1000)
TASK4_KEY_128 = bytes.fromhex("00112233445566778899aabbccddeeff")
TASK4_IV = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class AESByteTests(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip_all_modes_key_sizes_and_edge_lengths(self) -> None:
        for key_bits in ALL_KEY_SIZES:
            key = generate_random_key(key_bits)
            for mode in ALL_MODES:
                for size in EDGE_SIZES:
                    plaintext = bytes((i % 251 for i in range(size)))
                    result = encrypt_bytes(plaintext, key, mode=mode)
                    decrypted = decrypt_bytes(result.ciphertext, key, mode=mode, iv=result.iv)
                    self.assertEqual(decrypted, plaintext)
                    self.assertEqual(result.mode, mode)
                    self.assertEqual(result.key_size_bits, key_bits)
                    if mode == "ECB":
                        self.assertIsNone(result.iv)
                    else:
                        self.assertIsNotNone(result.iv)
                        self.assertEqual(len(result.iv or b""), BLOCK_SIZE)

    def test_block_modes_pad_and_stream_modes_do_not_pad(self) -> None:
        key = generate_random_key(128)
        plaintext = b"12345"
        for mode in ALL_MODES:
            result = encrypt_bytes(plaintext, key, mode=mode)
            if mode in BLOCK_MODES:
                self.assertEqual(len(result.ciphertext) % BLOCK_SIZE, 0)
                self.assertGreater(len(result.ciphertext), len(plaintext))
            else:
                self.assertEqual(len(result.ciphertext), len(plaintext))

    def test_invalid_padding_detection(self) -> None:
        with self.assertRaises(InvalidPaddingError):
            unpad_pkcs7(b"1234567890123450")

    def test_parse_user_key_hex(self) -> None:
        key = parse_user_key("00112233445566778899aabbccddeeff", 128)
        self.assertEqual(key.hex(), "00112233445566778899aabbccddeeff")


class KeyManagerTests(unittest.TestCase):
    def test_save_and_load_protected_key(self) -> None:
        key = generate_random_key(256)
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "secret.akey"
            save_protected_key(key, "strong-password", path)
            loaded_key, meta = load_protected_key(path, "strong-password")
            self.assertEqual(loaded_key, key)
            self.assertEqual(meta.key_size_bits, 256)

    def test_wrong_password_rejected(self) -> None:
        key = generate_random_key(128)
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "secret.akey"
            save_protected_key(key, "right-pass", path)
            with self.assertRaises(AuthenticationError):
                load_protected_key(path, "wrong-pass")


class FileProcessorTests(unittest.TestCase):
    def test_file_roundtrip_all_modes_and_edge_lengths(self) -> None:
        key = generate_random_key(256)
        for mode in ALL_MODES:
            for size in EDGE_SIZES:
                data = bytes((i % 251 for i in range(size)))
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp = Path(tmp_dir)
                    plain = tmp / f"plain_{mode}_{size}.bin"
                    enc = tmp / f"plain_{mode}_{size}.bin.aes"
                    dec = tmp / f"plain_{mode}_{size}.bin.dec"
                    plain.write_bytes(data)

                    header = encrypt_file(plain, enc, key=key, mode=mode, chunk_size=4096)
                    decrypt_file(enc, dec, key=key, chunk_size=4096)
                    self.assertEqual(dec.read_bytes(), data)
                    self.assertEqual(header.mode, mode)
                    self.assertEqual(header.original_size, len(data))

    def test_file_roundtrip_multichunk(self) -> None:
        data = (b"OpenAI" * 10000) + b"END"
        key = generate_random_key(256)
        with tempfile.TemporaryDirectory() as tmp_dir:
            plain = Path(tmp_dir) / "plain.bin"
            enc = Path(tmp_dir) / "plain.bin.aes"
            dec = Path(tmp_dir) / "plain.bin.dec"
            plain.write_bytes(data)

            encrypt_file(plain, enc, key=key, mode="CFB", chunk_size=4096)
            decrypt_file(enc, dec, key=key, chunk_size=4096)
            self.assertEqual(dec.read_bytes(), data)

    def test_header_is_readable_and_contains_original_size(self) -> None:
        key = generate_random_key(128)
        with tempfile.TemporaryDirectory() as tmp_dir:
            plain = Path(tmp_dir) / "p.txt"
            enc = Path(tmp_dir) / "p.txt.aes"
            data = b"abc"
            plain.write_bytes(data)
            encrypt_file(plain, enc, key=key, mode="OFB")
            with enc.open("rb") as f:
                header = parse_header(f.read(HEADER_STRUCT.size))
            self.assertIsInstance(header, FileHeader)
            self.assertEqual(header.mode, "OFB")
            self.assertEqual(header.key_size_bits, 128)
            self.assertEqual(header.original_size, len(data))
            self.assertEqual(len(header.iv), BLOCK_SIZE)

    def test_inspect_and_suggest_paths(self) -> None:
        key = generate_random_key(128)
        with tempfile.TemporaryDirectory() as tmp_dir:
            plain = Path(tmp_dir) / "note.txt"
            enc = Path(suggest_encrypted_output_path(plain))
            dec = Path(suggest_decrypted_output_path(enc))
            plain.write_bytes(b"hello")
            encrypt_file(plain, enc, key=key, mode="CBC")
            header = inspect_encrypted_file(enc)
            self.assertEqual(header.mode, "CBC")
            self.assertEqual(dec.name, "note.txt")


class Task4CorrectnessTests(unittest.TestCase):
    def test_encrypt_then_decrypt_restore_original_text_file(self) -> None:
        """Task 4: encrypt then decrypt must restore the original file exactly."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            plain = tmp / "original.txt"
            enc = tmp / "original.txt.aes"
            dec = tmp / "original_decrypted.txt"
            plain.write_bytes(b"Task 4 correctness test for AES file encryption.\n" * 50)

            encrypt_file(plain, enc, key=TASK4_KEY_128, mode="CBC", iv=TASK4_IV)
            decrypt_file(enc, dec, key=TASK4_KEY_128)

            self.assertTrue(filecmp.cmp(plain, dec, shallow=False))
            self.assertEqual(sha256_file(plain), sha256_file(dec))

    def test_encrypt_then_decrypt_restore_original_binary_file(self) -> None:
        """Task 4: binary data must also be restored correctly."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            plain = tmp / "binary.bin"
            enc = tmp / "binary.bin.aes"
            dec = tmp / "binary_decrypted.bin"
            plain.write_bytes(bytes(range(256)) * 100)

            encrypt_file(plain, enc, key=TASK4_KEY_128, mode="CBC", iv=TASK4_IV)
            decrypt_file(enc, dec, key=TASK4_KEY_128)

            self.assertEqual(sha256_file(plain), sha256_file(dec))

    def test_wrong_key_should_not_restore_file(self) -> None:
        """Task 4: decrypting with a wrong key must fail for CBC because padding is invalid."""
        wrong_key = bytes.fromhex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            plain = tmp / "secret.txt"
            enc = tmp / "secret.txt.aes"
            dec = tmp / "secret_decrypted.txt"
            plain.write_bytes(b"Secret data for wrong-key test.")

            encrypt_file(plain, enc, key=TASK4_KEY_128, mode="CBC", iv=TASK4_IV)
            with self.assertRaises(Exception):
                decrypt_file(enc, dec, key=wrong_key)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL not available")
class OpenSSLCompatibilityTests(unittest.TestCase):
    OPENSSL_ALGORITHMS: dict[tuple[int, str], str] = {
        (128, "ECB"): "aes-128-ecb",
        (128, "CBC"): "aes-128-cbc",
        (128, "CFB"): "aes-128-cfb",
        (128, "OFB"): "aes-128-ofb",
        (192, "ECB"): "aes-192-ecb",
        (192, "CBC"): "aes-192-cbc",
        (192, "CFB"): "aes-192-cfb",
        (192, "OFB"): "aes-192-ofb",
        (256, "ECB"): "aes-256-ecb",
        (256, "CBC"): "aes-256-cbc",
        (256, "CFB"): "aes-256-cfb",
        (256, "OFB"): "aes-256-ofb",
    }

    TEST_KEYS: dict[int, bytes] = {
        128: bytes.fromhex("00112233445566778899aabbccddeeff"),
        192: bytes.fromhex("00112233445566778899aabbccddeeff0011223344556677"),
        256: bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
    }

    def _openssl_encrypt(self, algorithm: str, key_hex: str, plaintext: bytes, iv_hex: str | None = None) -> bytes:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            in_file = tmp / "plain.bin"
            out_file = tmp / "cipher.bin"
            in_file.write_bytes(plaintext)

            cmd = [
                "openssl",
                "enc",
                f"-{algorithm}",
                "-K",
                key_hex,
                "-nosalt",
                "-in",
                str(in_file),
                "-out",
                str(out_file),
            ]
            if iv_hex is not None:
                cmd.extend(["-iv", iv_hex])

            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                self.fail(f"OpenSSL failed: {result.stderr}")
            return out_file.read_bytes()

    def test_bytes_output_matches_openssl_all_modes_and_key_sizes(self) -> None:
        """Task 4: byte-level AES output must match OpenSSL for the same key/IV."""
        for key_bits in ALL_KEY_SIZES:
            key = self.TEST_KEYS[key_bits]
            for mode in ALL_MODES:
                algorithm = self.OPENSSL_ALGORITHMS[(key_bits, mode)]
                iv = None if mode == "ECB" else TASK4_IV
                plaintext = (
                    f"AES interoperability test - {key_bits}-bit {mode} mode."
                ).encode("ascii")
                ours = encrypt_bytes(plaintext, key, mode=mode, iv=iv)
                theirs = self._openssl_encrypt(
                    algorithm,
                    key.hex(),
                    plaintext,
                    None if iv is None else iv.hex(),
                )
                self.assertEqual(ours.ciphertext, theirs, msg=f"Mismatch at key_bits={key_bits}, mode={mode}")

    def test_file_payload_matches_openssl_after_removing_project_header(self) -> None:
        """Task 4: encrypted file payload must match OpenSSL after removing the project header."""
        key = self.TEST_KEYS[128]
        plaintext = b"File-level OpenSSL comparison for Task 4."
        for mode in ALL_MODES:
            algorithm = self.OPENSSL_ALGORITHMS[(128, mode)]
            iv = None if mode == "ECB" else TASK4_IV
            openssl_payload = self._openssl_encrypt(
                algorithm,
                key.hex(),
                plaintext,
                None if iv is None else iv.hex(),
            )

            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp = Path(tmp_dir)
                plain = tmp / "plain.bin"
                enc = tmp / "project_output.aes"
                plain.write_bytes(plaintext)
                encrypt_file(plain, enc, key=key, mode=mode, iv=iv)
                project_payload = enc.read_bytes()[HEADER_STRUCT.size:]

            self.assertEqual(project_payload, openssl_payload, msg=f"File payload mismatch at mode={mode}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
