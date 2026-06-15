from __future__ import annotations

"""Benchmark encryption/decryption time for Task 4.

This script creates test files with sizes 1KB, 1MB, and 100MB,
then measures AES file encryption/decryption time. It also verifies
that the decrypted output is identical to the original file by SHA-256.
"""

import argparse
import csv
import hashlib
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
QUICK_SIZES = [
    ("1KB", 1 * 1024),
    ("1MB", 1 * 1024 * 1024),
]
DEFAULT_MODES = ("CBC",)
DEFAULT_KEY_SIZE_BITS = 128
DEFAULT_KEY_HEX = "00112233445566778899aabbccddeeff"
DEFAULT_IV_HEX = "0102030405060708090a0b0c0d0e0f10"


def _create_test_file(path: Path, size: int) -> None:
    """Create a deterministic binary file of exactly `size` bytes."""
    if path.exists() and path.stat().st_size == size:
        return

    pattern = bytes(range(256)) * 4096  # 1MB pattern
    remaining = size
    with path.open("wb") as f:
        while remaining > 0:
            piece = pattern[: min(len(pattern), remaining)]
            f.write(piece)
            remaining -= len(piece)


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def run_benchmark(
    modes: tuple[str, ...] = DEFAULT_MODES,
    key_size_bits: int = DEFAULT_KEY_SIZE_BITS,
    quick: bool = False,
    work_dir: str | Path | None = None,
) -> list[dict[str, str | float | int]]:
    """Run benchmark and return rows for report/CSV."""
    results: list[dict[str, str | float | int]] = []
    normalized_modes = tuple(mode.upper() for mode in modes)
    for mode in normalized_modes:
        if mode not in VALID_AES_MODES:
            raise ValueError(f"Unsupported mode: {mode}")

    sizes = QUICK_SIZES if quick else SIZES

    # Use a deterministic fixed key/IV for report reproducibility.
    if key_size_bits == 128:
        key = bytes.fromhex(DEFAULT_KEY_HEX)
    else:
        key = generate_random_key(key_size_bits)
    fixed_iv = bytes.fromhex(DEFAULT_IV_HEX)

    temp_context = tempfile.TemporaryDirectory(prefix="aes_task4_bench_") if work_dir is None else None
    base_dir = Path(temp_context.name if temp_context is not None else work_dir)  # type: ignore[arg-type]
    base_dir.mkdir(parents=True, exist_ok=True)

    try:
        for mode in normalized_modes:
            for label, size in sizes:
                plain_path = base_dir / f"input_{label}_{mode}.bin"
                enc_path = base_dir / f"input_{label}_{mode}.bin.aes"
                dec_path = base_dir / f"input_{label}_{mode}_decrypted.bin"
                _create_test_file(plain_path, size)

                original_hash = _sha256_file(plain_path)

                t0 = time.perf_counter()
                encrypt_file(
                    plain_path,
                    enc_path,
                    key=key,
                    mode=mode,
                    iv=None if mode == "ECB" else fixed_iv,
                )
                t1 = time.perf_counter()

                t2 = time.perf_counter()
                decrypt_file(enc_path, dec_path, key=key)
                t3 = time.perf_counter()

                decrypted_hash = _sha256_file(dec_path)
                restored = original_hash == decrypted_hash
                if not restored:
                    raise RuntimeError(f"Benchmark roundtrip failed for {label} {mode}.")

                results.append(
                    {
                        "file_size_label": label,
                        "file_size_bytes": size,
                        "mode": mode,
                        "key_size_bits": key_size_bits,
                        "encrypt_seconds": round(t1 - t0, 6),
                        "decrypt_seconds": round(t3 - t2, 6),
                        "original_sha256": original_hash,
                        "decrypted_sha256": decrypted_hash,
                        "restore_status": "DAT" if restored else "KHONG_DAT",
                    }
                )
    finally:
        if temp_context is not None:
            temp_context.cleanup()

    return results


def save_csv(results: list[dict[str, str | float | int]], output_path: str | Path = "task4_results/benchmark_results.csv") -> Path:
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "file_size_label",
        "file_size_bytes",
        "mode",
        "key_size_bits",
        "encrypt_seconds",
        "decrypt_seconds",
        "original_sha256",
        "decrypted_sha256",
        "restore_status",
    ]
    with output.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return output


def print_markdown_table(results: list[dict[str, str | float | int]]) -> None:
    print("| Kich thuoc file | Mode | Do dai khoa | Ma hoa (s) | Giai ma (s) | Ket qua |")
    print("|---|---|---:|---:|---:|---|")
    for row in results:
        print(
            f"| {row['file_size_label']} | {row['mode']} | {row['key_size_bits']} | "
            f"{row['encrypt_seconds']} | {row['decrypt_seconds']} | {row['restore_status']} |"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Task 4 benchmark for AES file encryption.")
    parser.add_argument(
        "--modes",
        nargs="+",
        default=list(DEFAULT_MODES),
        help="AES modes to benchmark: ECB CBC CFB OFB. Default: CBC.",
    )
    parser.add_argument("--key-size", type=int, default=DEFAULT_KEY_SIZE_BITS, choices=(128, 192, 256))
    parser.add_argument("--csv", default="task4_results/benchmark_results.csv")
    parser.add_argument("--quick", action="store_true", help="Skip 100MB benchmark for fast local checking.")
    parser.add_argument("--work-dir", default=None, help="Optional directory to keep generated test files.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    data = run_benchmark(tuple(args.modes), args.key_size, quick=args.quick, work_dir=args.work_dir)
    print_markdown_table(data)
    csv_path = save_csv(data, args.csv)
    print(f"\nSaved results to: {csv_path.resolve()}")
