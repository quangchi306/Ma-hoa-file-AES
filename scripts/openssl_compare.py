from __future__ import annotations

"""Compare AES output of this project with OpenSSL for Task 4.

Two comparisons are performed:
1. Byte-level encryption from core.aes_engine.encrypt_bytes().
2. File-level encryption from core.file_processor.encrypt_file().
   Because the project .aes file contains a 32-byte custom header,
   the header is removed before comparing ciphertext with OpenSSL.
"""

import argparse
import csv
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.aes_engine import encrypt_bytes
from core.file_format import HEADER_STRUCT
from core.file_processor import encrypt_file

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

TEST_IV = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
ALL_MODES = ("ECB", "CBC", "CFB", "OFB")
ALL_KEY_SIZES = (128, 192, 256)


def openssl_encrypt(
    algorithm: str,
    key_hex: str,
    plaintext: bytes,
    iv_hex: str | None = None,
) -> bytes:
    if not shutil.which("openssl"):
        raise RuntimeError("OpenSSL executable was not found. Please install OpenSSL and add it to PATH.")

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


def compare_all() -> list[dict[str, str | int]]:
    rows: list[dict[str, str | int]] = []

    for key_bits in ALL_KEY_SIZES:
        key = TEST_KEYS[key_bits]
        for mode in ALL_MODES:
            algorithm = OPENSSL_ALGORITHMS[(key_bits, mode)]
            iv = None if mode == "ECB" else TEST_IV
            plaintext = (
                f"AES OpenSSL compatibility test - {key_bits}-bit {mode}. "
                "This plaintext is used for Task 4 verification."
            ).encode("ascii")

            openssl_result = openssl_encrypt(
                algorithm,
                key.hex(),
                plaintext,
                None if iv is None else iv.hex(),
            )

            # 1) Byte-level comparison.
            project_bytes = encrypt_bytes(plaintext, key, mode=mode, iv=iv).ciphertext
            byte_match = project_bytes == openssl_result
            rows.append(
                {
                    "comparison_type": "bytes",
                    "key_size_bits": key_bits,
                    "mode": mode,
                    "algorithm": algorithm,
                    "project_output_hex": project_bytes.hex(),
                    "openssl_output_hex": openssl_result.hex(),
                    "status": "DAT" if byte_match else "KHONG_DAT",
                }
            )

            # 2) File-level comparison. Strip the project header before comparing.
            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp = Path(tmp_dir)
                plain_file = tmp / "plain.bin"
                project_file = tmp / "project_output.aes"
                plain_file.write_bytes(plaintext)
                encrypt_file(plain_file, project_file, key=key, mode=mode, iv=iv)
                project_payload = project_file.read_bytes()[HEADER_STRUCT.size :]

            file_match = project_payload == openssl_result
            rows.append(
                {
                    "comparison_type": "file_payload_without_header",
                    "key_size_bits": key_bits,
                    "mode": mode,
                    "algorithm": algorithm,
                    "project_output_hex": project_payload.hex(),
                    "openssl_output_hex": openssl_result.hex(),
                    "status": "DAT" if file_match else "KHONG_DAT",
                }
            )

    return rows


def save_csv(rows: list[dict[str, str | int]], output_path: str | Path) -> Path:
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "comparison_type",
        "key_size_bits",
        "mode",
        "algorithm",
        "project_output_hex",
        "openssl_output_hex",
        "status",
    ]
    with output.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return output


def print_table(rows: list[dict[str, str | int]]) -> None:
    print("| Loai so sanh | Key | Mode | OpenSSL | Ket qua |")
    print("|---|---:|---|---|---|")
    for row in rows:
        print(
            f"| {row['comparison_type']} | {row['key_size_bits']} | {row['mode']} | "
            f"{row['algorithm']} | {row['status']} |"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Compare project AES output with OpenSSL.")
    parser.add_argument("--csv", default="task4_results/openssl_compare_results.csv")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        rows = compare_all()
    except RuntimeError as exc:
        print(f"OpenSSL comparison could not run: {exc}")
        return 2

    print_table(rows)
    csv_path = save_csv(rows, args.csv)
    all_ok = all(row["status"] == "DAT" for row in rows)
    print(f"\nSaved results to: {csv_path.resolve()}")
    print("Overall:", "DAT" if all_ok else "KHONG_DAT")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
