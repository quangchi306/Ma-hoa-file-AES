from __future__ import annotations

"""One-command runner for Task 4: tests, OpenSSL comparison, and benchmark."""

import argparse
from datetime import datetime
from pathlib import Path
import subprocess
import sys

ROOT_DIR = Path(__file__).resolve().parent
RESULT_DIR = ROOT_DIR / "task4_results"


def run_command(command: list[str], title: str) -> int:
    print(f"\n===== {title} =====")
    print("Command:", " ".join(command))
    result = subprocess.run(command, cwd=ROOT_DIR)
    status = "DAT" if result.returncode == 0 else "KHONG_DAT"
    print(f"Ket qua {title}: {status}")
    return result.returncode


def write_summary(results: list[tuple[str, int]]) -> Path:
    RESULT_DIR.mkdir(exist_ok=True)
    summary_path = RESULT_DIR / "task4_summary.txt"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "BAO CAO TOM TAT NHIEM VU 4",
        f"Thoi gian chay: {now}",
        "",
    ]
    for name, code in results:
        lines.append(f"{name}: {'DAT' if code == 0 else 'KHONG_DAT'}")
    overall = all(code == 0 for _, code in results)
    lines.append("")
    lines.append(f"Ket luan chung: {'DAT' if overall else 'KHONG_DAT'}")
    summary_path.write_text("\n".join(lines), encoding="utf-8")
    return summary_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Task 4 validation for AES project.")
    parser.add_argument(
        "command",
        nargs="?",
        default="all",
        choices=("test", "openssl", "benchmark", "all"),
        help="What to run. Default: all.",
    )
    parser.add_argument("--quick", action="store_true", help="Skip 100MB benchmark for quick checking.")
    parser.add_argument(
        "--modes",
        nargs="+",
        default=["CBC"],
        help="Modes for benchmark. Default: CBC. Example: --modes CBC CFB OFB ECB",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    RESULT_DIR.mkdir(exist_ok=True)
    results: list[tuple[str, int]] = []

    if args.command in ("test", "all"):
        code = run_command([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], "TEST CASES")
        results.append(("Test cases", code))

    if args.command in ("openssl", "all"):
        code = run_command(
            [sys.executable, "scripts/openssl_compare.py", "--csv", str(RESULT_DIR / "openssl_compare_results.csv")],
            "SO SANH OPENSSL",
        )
        results.append(("OpenSSL comparison", code))

    if args.command in ("benchmark", "all"):
        benchmark_cmd = [
            sys.executable,
            "scripts/benchmark.py",
            "--csv",
            str(RESULT_DIR / "benchmark_results.csv"),
            "--modes",
            *args.modes,
        ]
        if args.quick:
            benchmark_cmd.append("--quick")
        code = run_command(benchmark_cmd, "BENCHMARK")
        results.append(("Benchmark", code))

    summary_path = write_summary(results)
    print(f"\nDa luu tom tat vao: {summary_path}")
    print(f"Thu muc ket qua: {RESULT_DIR}")
    return 0 if all(code == 0 for _, code in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
