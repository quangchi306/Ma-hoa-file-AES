from __future__ import annotations

"""Compare project AES byte encryption with OpenSSL for ECB/CBC/CFB/OFB."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.aes_engine import encrypt_bytes

OPENSSL_ALGORITHMS = {
    "ECB": "aes-128-ecb",
    "CBC": "aes-128-cbc",
    "CFB": "aes-128-cfb",
    "OFB": "aes-128-ofb",
}


def openssl_encrypt(algorithm: str, key_hex: str, plaintext: bytes, iv_hex: str | None = None) -> bytes:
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
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    ok = True

    for mode, algorithm in OPENSSL_ALGORITHMS.items():
        plaintext = f"AES OpenSSL compatibility test for {mode}.".encode("ascii")
        project_result = encrypt_bytes(plaintext, key, mode=mode, iv=None if mode == "ECB" else iv)
        openssl_result = openssl_encrypt(
            algorithm,
            key.hex(),
            plaintext,
            None if mode == "ECB" else iv.hex(),
        )
        matches = project_result.ciphertext == openssl_result
        ok = ok and matches
        status = "PASS" if matches else "FAIL"
        print(f"{mode}: {status} project={project_result.ciphertext.hex()} openssl={openssl_result.hex()}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
