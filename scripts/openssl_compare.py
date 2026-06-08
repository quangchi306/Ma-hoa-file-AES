from __future__ import annotations

"""Compare project AES byte encryption with OpenSSL for ECB/CBC/CFB/OFB.

Tests all combinations of:
  - Key sizes : 128-bit (16 bytes), 192-bit (24 bytes), 256-bit (32 bytes)
  - Block modes: ECB, CBC, CFB, OFB
"""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.aes_engine import encrypt_bytes

# Map (key_bits, mode) -> OpenSSL algorithm string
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

# Fixed test keys for each key size (deterministic, easy to reproduce)
TEST_KEYS: dict[int, bytes] = {
    128: bytes.fromhex("00112233445566778899aabbccddeeff"),
    192: bytes.fromhex("00112233445566778899aabbccddeeff0011223344556677"),
    256: bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
}

TEST_IV = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")


def openssl_encrypt(
    algorithm: str,
    key_hex: str,
    plaintext: bytes,
    iv_hex: str | None = None,
) -> bytes:
    if not shutil.which("openssl"):
        raise RuntimeError("OpenSSL executable was not found.")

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
            raise RuntimeError(result.stderr.strip())
        return out_file.read_bytes()


def main() -> int:
    ok = True

    for (key_bits, mode), algorithm in OPENSSL_ALGORITHMS.items():
        key = TEST_KEYS[key_bits]
        iv = None if mode == "ECB" else TEST_IV
        plaintext = (
            f"AES OpenSSL compatibility test – {key_bits}-bit {mode}."
            .encode("ascii")
        )

        project_result = encrypt_bytes(plaintext, key, mode=mode, iv=iv)
        openssl_result = openssl_encrypt(
            algorithm,
            key.hex(),
            plaintext,
            None if iv is None else iv.hex(),
        )

        matches = project_result.ciphertext == openssl_result
        ok = ok and matches
        status = "PASS" if matches else "FAIL"
        print(
            f"[{key_bits}-bit {mode:3s}] {status}"
            f"  project={project_result.ciphertext.hex()}"
            f"  openssl={openssl_result.hex()}"
        )

    print()
    print("Overall:", "ALL PASS" if ok else "SOME TESTS FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())