from __future__ import annotations

"""Benchmark encryption/decryption time for 1KB, 1MB, and 100MB files."""

import argparse
import csv
from pathlib import Path
import sys
import tempfile
import time

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.aes_engine import VALID_AES_MODES, generate_random_key
from core.file_processor import decrypt_file, encrypt_file

SIZES = [
    ("1KB", 1 * 1024),
    ("1MB", 1 * 1024 * 1024),
    ("100MB", 100 * 1024 * 1024),
]
DEFAULT_MODES = ("CBC", "CFB", "OFB", "ECB")


def _create_test_file(path: Path, size: int) -> None:
    chunk = b"A" * (1024 * 1024)
    remaining = size
    with path.open("wb") as f:
        while remaining > 0:
            piece = chunk[: min(len(chunk), remaining)]
            f.write(piece)
            remaining -= len(piece)


def run_benchmark(
    modes: tuple[str, ...] = DEFAULT_MODES,
    key_size_bits: int = 256,
) -> list[dict[str, str | float | int]]:
    results: list[dict[str, str | float | int]] = []
    normalized_modes = tuple(mode.upper() for mode in modes)
    for mode in normalized_modes:
        if mode not in VALID_AES_MODES:
            raise ValueError(f"Unsupported mode: {mode}")

    with tempfile.TemporaryDirectory(prefix="aes_bench_") as tmp_dir:
        tmp = Path(tmp_dir)
        for mode in normalized_modes:
            key = generate_random_key(key_size_bits)
            for label, size in SIZES:
                plain_path = tmp / f"{label}_{mode}.bin"
                enc_path = tmp / f"{label}_{mode}.bin.aes"
                dec_path = tmp / f"{label}_{mode}.bin.dec"
                _create_test_file(plain_path, size)

                t0 = time.perf_counter()
                encrypt_file(plain_path, enc_path, key=key, mode=mode)
                t1 = time.perf_counter()

                t2 = time.perf_counter()
                decrypt_file(enc_path, dec_path, key=key)
                t3 = time.perf_counter()

                if dec_path.read_bytes() != plain_path.read_bytes():
                    raise RuntimeError(f"Benchmark roundtrip failed for {label} {mode}.")

                results.append(
                    {
                        "file_size_label": label,
                        "file_size_bytes": size,
                        "mode": mode,
                        "key_size_bits": key_size_bits,
                        "encrypt_seconds": round(t1 - t0, 6),
                        "decrypt_seconds": round(t3 - t2, 6),
                    }
                )

    return results


def save_csv(results: list[dict[str, str | float | int]], output_path: str | Path = "benchmark_results.csv") -> Path:
    output = Path(output_path)
    with output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "file_size_label",
                "file_size_bytes",
                "mode",
                "key_size_bits",
                "encrypt_seconds",
                "decrypt_seconds",
            ],
        )
        writer.writeheader()
        writer.writerows(results)
    return output


def print_markdown_table(results: list[dict[str, str | float | int]]) -> None:
    print("| File size | Mode | Key size | Encrypt (s) | Decrypt (s) |")
    print("|---|---:|---:|---:|---:|")
    for row in results:
        print(
            f"| {row['file_size_label']} | {row['mode']} | {row['key_size_bits']} | "
            f"{row['encrypt_seconds']} | {row['decrypt_seconds']} |"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark AES file encryption modes.")
    parser.add_argument(
        "--modes",
        nargs="+",
        default=list(DEFAULT_MODES),
        help="AES modes to benchmark: ECB CBC CFB OFB",
    )
    parser.add_argument("--key-size", type=int, default=256, choices=(128, 192, 256))
    parser.add_argument("--csv", default="benchmark_results.csv")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    data = run_benchmark(tuple(args.modes), args.key_size)
    print_markdown_table(data)
    csv_path = save_csv(data, args.csv)
    print(f"\nSaved results to: {csv_path.resolve()}")
