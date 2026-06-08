from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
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


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL not available")
class OpenSSLCompatibilityTests(unittest.TestCase):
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

def test_all_modes_match_openssl(self) -> None:
        """Verify project output matches OpenSSL for all 3 key sizes × 4 modes."""
        # Fixed test keys, one per key size
        test_keys: dict[int, bytes] = {
            128: bytes.fromhex("00112233445566778899aabbccddeeff"),
            192: bytes.fromhex("00112233445566778899aabbccddeeff0011223344556677"),
            256: bytes.fromhex(
                "00112233445566778899aabbccddeeff"
                "00112233445566778899aabbccddeeff"
            ),
        }
        iv = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")

        # Map (key_bits, mode) -> OpenSSL algorithm string
        openssl_alg: dict[tuple[int, str], str] = {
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

        for key_bits in ALL_KEY_SIZES:
            key = test_keys[key_bits]
            for mode in ALL_MODES:
                algorithm = openssl_alg[(key_bits, mode)]
                case_iv = None if mode == "ECB" else iv
                plaintext = (
                    f"AES interoperability test – {key_bits}-bit {mode} mode."
                    .encode("ascii")
                )
                ours = encrypt_bytes(plaintext, key, mode=mode, iv=case_iv)
                theirs = self._openssl_encrypt(
                    algorithm,
                    key.hex(),
                    plaintext,
                    None if case_iv is None else case_iv.hex(),
                )
                self.assertEqual(
                    ours.ciphertext,
                    theirs,
                    msg=f"Mismatch at key_bits={key_bits}, mode={mode}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
