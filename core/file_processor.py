from __future__ import annotations

"""Chunk-based file encryption/decryption for large files."""

import os
from pathlib import Path
import tempfile
from typing import Callable, Optional
from dataclasses import dataclass, field
import tarfile

from .aes_engine import (
    BLOCK_MODES,
    BLOCK_SIZE,
    InvalidPaddingError,
    create_cipher,
    generate_iv,
    pad_pkcs7,
    unpad_pkcs7,
    validate_key,
    validate_mode,
)
from .file_format import (
    HEADER_STRUCT,
    FileFormatError,
    FileHeader,
    build_header,
    parse_header,
    read_header_from_path,
    read_header_from_stream,
)

DEFAULT_CHUNK_SIZE = 1024 * 1024
ProgressCallback = Optional[Callable[[float, str], None]]


class FileProcessorError(Exception):
    """Base exception for file processing operations."""


def _notify(callback: ProgressCallback, percent: float, message: str) -> None:
    if callback is not None:
        callback(max(0.0, min(100.0, percent)), message)


def suggest_encrypted_output_path(input_path: str | Path) -> str:
    path = Path(input_path)
    return str(path.with_suffix(path.suffix + ".aes"))


def suggest_decrypted_output_path(input_path: str | Path) -> str:
    path = Path(input_path)
    if path.suffix.lower() == ".aes":
        return str(path.with_suffix(""))
    return str(path.with_name(path.name + ".dec"))


def inspect_encrypted_file(input_path: str | Path) -> FileHeader:
    return read_header_from_path(input_path)


def _ensure_distinct_paths(input_path: Path, output_path: Path) -> None:
    try:
        if input_path.resolve() == output_path.resolve():
            raise FileProcessorError("Input and output paths must be different.")
    except FileNotFoundError:
        pass


def _validate_chunk_size(chunk_size: int, mode: str) -> None:
    if chunk_size <= 0:
        raise FileProcessorError("Chunk size must be positive.")
    if mode in BLOCK_MODES and chunk_size < BLOCK_SIZE * 2:
        raise FileProcessorError("Chunk size must be at least 32 bytes for ECB/CBC.")


def _make_temp_path(output_path: Path, prefix: str) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=prefix, dir=str(output_path.parent))
    os.close(tmp_fd)
    return Path(tmp_name)


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key: bytes,
    mode: str = "CBC",
    iv: bytes | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: ProgressCallback = None,
) -> FileHeader:
    """Encrypt a file while streaming the content in chunks."""
    validate_key(key)
    normalized_mode = validate_mode(mode)
    _validate_chunk_size(chunk_size, normalized_mode)

    input_path = Path(input_path)
    output_path = Path(output_path)
    if not input_path.is_file():
        raise FileProcessorError("Input file does not exist.")
    _ensure_distinct_paths(input_path, output_path)

    original_size = input_path.stat().st_size
    used_iv = None if normalized_mode == "ECB" else (iv or generate_iv())
    header_bytes = build_header(normalized_mode, len(key) * 8, original_size, used_iv)
    header = FileHeader(
        mode=normalized_mode,
        key_size_bits=len(key) * 8,
        original_size=original_size,
        iv=used_iv or (b"\x00" * BLOCK_SIZE),
    )
    cipher = create_cipher(key, normalized_mode, used_iv)

    _notify(progress_callback, 0, "Starting encryption...")
    temp_output = _make_temp_path(output_path, "aes_enc_")

    try:
        with input_path.open("rb") as src, temp_output.open("wb") as dst:
            dst.write(header_bytes)
            processed = 0

            if normalized_mode in BLOCK_MODES:
                buffer = b""
                while True:
                    chunk = src.read(chunk_size)
                    if not chunk:
                        break
                    processed += len(chunk)
                    buffer += chunk

                    if len(buffer) > BLOCK_SIZE:
                        process_len = ((len(buffer) - BLOCK_SIZE) // BLOCK_SIZE) * BLOCK_SIZE
                        if process_len > 0:
                            dst.write(cipher.encrypt(buffer[:process_len]))
                            buffer = buffer[process_len:]

                    percent = 100.0 if original_size == 0 else (processed / original_size) * 100
                    _notify(progress_callback, percent * 0.95, "Encrypting data...")

                dst.write(cipher.encrypt(pad_pkcs7(buffer, BLOCK_SIZE)))
            else:
                while True:
                    chunk = src.read(chunk_size)
                    if not chunk:
                        break
                    processed += len(chunk)
                    dst.write(cipher.encrypt(chunk))
                    percent = 100.0 if original_size == 0 else (processed / original_size) * 100
                    _notify(progress_callback, percent * 0.95, "Encrypting data...")

        temp_output.replace(output_path)
    except Exception:
        if temp_output.exists():
            temp_output.unlink()
        raise

    _notify(progress_callback, 100, "Encryption completed.")
    return header


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: ProgressCallback = None,
) -> FileHeader:
    """Decrypt a previously encrypted file produced by encrypt_file()."""
    validate_key(key)

    input_path = Path(input_path)
    output_path = Path(output_path)
    if not input_path.is_file():
        raise FileProcessorError("Input encrypted file does not exist.")
    _ensure_distinct_paths(input_path, output_path)

    total_size = input_path.stat().st_size
    if total_size < HEADER_STRUCT.size:
        raise FileFormatError("Encrypted file is too small to contain a valid header.")

    _notify(progress_callback, 0, "Starting decryption...")

    with input_path.open("rb") as src:
        header = read_header_from_stream(src)
        if len(key) * 8 != header.key_size_bits:
            raise FileProcessorError(
                f"Current key is {len(key) * 8} bits but this file requires {header.key_size_bits} bits."
            )
        _validate_chunk_size(chunk_size, header.mode)

        cipher = create_cipher(key, header.mode, None if header.mode == "ECB" else header.iv)
        ciphertext_size = total_size - HEADER_STRUCT.size
        if header.mode in BLOCK_MODES and (ciphertext_size < BLOCK_SIZE or ciphertext_size % BLOCK_SIZE != 0):
            raise FileFormatError("Ciphertext payload length is invalid for ECB/CBC.")

        temp_output = _make_temp_path(output_path, "aes_dec_")
        processed = 0

        try:
            with temp_output.open("wb") as dst:
                if header.mode in BLOCK_MODES:
                    buffer = b""
                    while True:
                        chunk = src.read(chunk_size)
                        if not chunk:
                            break
                        processed += len(chunk)
                        buffer += chunk

                        if len(buffer) > BLOCK_SIZE:
                            process_len = ((len(buffer) - BLOCK_SIZE) // BLOCK_SIZE) * BLOCK_SIZE
                            if process_len > 0:
                                dst.write(cipher.decrypt(buffer[:process_len]))
                                buffer = buffer[process_len:]

                        percent = 100.0 if ciphertext_size == 0 else (processed / ciphertext_size) * 100
                        _notify(progress_callback, percent * 0.95, "Decrypting data...")

                    if not buffer or len(buffer) % BLOCK_SIZE != 0:
                        raise FileFormatError("Ciphertext payload length is invalid.")

                    try:
                        final_plain = unpad_pkcs7(cipher.decrypt(buffer), BLOCK_SIZE)
                    except InvalidPaddingError as exc:
                        raise FileProcessorError("Decryption failed. Wrong key or modified file.") from exc
                    dst.write(final_plain)
                else:
                    while True:
                        chunk = src.read(chunk_size)
                        if not chunk:
                            break
                        processed += len(chunk)
                        dst.write(cipher.decrypt(chunk))
                        percent = 100.0 if ciphertext_size == 0 else (processed / ciphertext_size) * 100
                        _notify(progress_callback, percent * 0.95, "Decrypting data...")

            if temp_output.stat().st_size != header.original_size:
                raise FileProcessorError("Decrypted output size does not match the original file size in the header.")

            temp_output.replace(output_path)
        except Exception:
            if temp_output.exists():
                temp_output.unlink()
            raise

    _notify(progress_callback, 100, "Decryption completed.")
    return header

@dataclass
class BatchItemResult:
    """Kết quả xử lý một file trong một lô mã hóa/giải mã nhiều file."""
    input_path: Path
    output_path: Path | None
    success: bool
    error: str | None = None


def collect_files_from_paths(paths: list[str | Path], recursive: bool = True) -> list[Path]:
    collected: list[Path] = []
    seen: set[Path] = set()

    for raw_path in paths:
        path = Path(raw_path)
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                collected.append(path)
        elif path.is_dir():
            pattern = "**/*" if recursive else "*"
            for sub_path in sorted(path.glob(pattern)):
                if sub_path.is_file():
                    resolved = sub_path.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        collected.append(sub_path)
        else:
            raise FileProcessorError(f"Path does not exist: {path}")

    return collected


def encrypt_paths(
    paths: list[str | Path],
    output_dir: str | Path,
    key: bytes,
    mode: str = "CBC",
    recursive: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: ProgressCallback = None,
) -> list[BatchItemResult]:
    output_dir = Path(output_dir)
    files = collect_files_from_paths(paths, recursive=recursive)
    if not files:
        raise FileProcessorError("No files found to encrypt.")

    # Xác định thư mục gốc của mỗi input để giữ cấu trúc tương đối khi ghi output
    root_dirs = [Path(p) for p in paths if Path(p).is_dir()]

    results: list[BatchItemResult] = []
    total = len(files)

    for index, file_path in enumerate(files):
        relative_root = next((root for root in root_dirs if _is_under(file_path, root)), None)
        if relative_root is not None:
            relative_path = file_path.resolve().relative_to(relative_root.resolve())
        else:
            relative_path = Path(file_path.name)

        target_path = output_dir / relative_path.parent / (relative_path.name + ".aes")

        def item_progress(percent: float, message: str) -> None:
            overall = ((index + (percent / 100.0)) / total) * 100.0
            _notify(progress_callback, overall, f"[{index + 1}/{total}] {file_path.name}: {message}")

        try:
            encrypt_file(
                input_path=file_path,
                output_path=target_path,
                key=key,
                mode=mode,
                chunk_size=chunk_size,
                progress_callback=item_progress,
            )
            results.append(BatchItemResult(input_path=file_path, output_path=target_path, success=True))
        except Exception as exc:
            results.append(BatchItemResult(input_path=file_path, output_path=None, success=False, error=str(exc)))

    _notify(progress_callback, 100, "Batch encryption completed.")
    return results


def decrypt_paths(
    paths: list[str | Path],
    output_dir: str | Path,
    key: bytes,
    recursive: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: ProgressCallback = None,
) -> list[BatchItemResult]:
    output_dir = Path(output_dir)
    files = collect_files_from_paths(paths, recursive=recursive)
    if not files:
        raise FileProcessorError("No files found to decrypt.")

    root_dirs = [Path(p) for p in paths if Path(p).is_dir()]

    results: list[BatchItemResult] = []
    total = len(files)

    for index, file_path in enumerate(files):
        relative_root = next((root for root in root_dirs if _is_under(file_path, root)), None)
        if relative_root is not None:
            relative_path = file_path.resolve().relative_to(relative_root.resolve())
        else:
            relative_path = Path(file_path.name)

        output_name = relative_path.name[:-4] if relative_path.name.lower().endswith(".aes") else relative_path.name + ".dec"
        target_path = output_dir / relative_path.parent / output_name

        def item_progress(percent: float, message: str) -> None:
            overall = ((index + (percent / 100.0)) / total) * 100.0
            _notify(progress_callback, overall, f"[{index + 1}/{total}] {file_path.name}: {message}")

        try:
            decrypt_file(
                input_path=file_path,
                output_path=target_path,
                key=key,
                chunk_size=chunk_size,
                progress_callback=item_progress,
            )
            results.append(BatchItemResult(input_path=file_path, output_path=target_path, success=True))
        except Exception as exc:
            results.append(BatchItemResult(input_path=file_path, output_path=None, success=False, error=str(exc)))

    _notify(progress_callback, 100, "Batch decryption completed.")
    return results


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False

def _build_tar_from_directory(directory: str | Path) -> Path:
    """Đóng gói toàn bộ thư mục (kể cả thư mục con rỗng) thành 1 file .tar tạm."""
    directory = Path(directory)
    if not directory.is_dir():
        raise FileProcessorError("Đường dẫn không phải là thư mục.")

    tmp_fd, tmp_name = tempfile.mkstemp(prefix="aes_dir_", suffix=".tar")
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)

    with tarfile.open(tmp_path, "w") as tar:
        tar.add(str(directory), arcname=directory.name)

    return tmp_path


def encrypt_directory(
    input_dir: str | Path,
    output_path: str | Path,
    key: bytes,
    mode: str = "CBC",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: ProgressCallback = None,
) -> FileHeader:
    """Đóng gói cả thư mục thành 1 file tar, sau đó mã hóa thành 1 file .aes duy nhất."""
    input_dir = Path(input_dir)
    if not input_dir.is_dir():
        raise FileProcessorError("Input phải là một thư mục.")

    _notify(progress_callback, 0, "Đang đóng gói thư mục...")
    tar_path = _build_tar_from_directory(input_dir)

    try:
        def inner_progress(percent: float, message: str) -> None:
            # 0-10% dành cho đóng gói, 10-100% dành cho mã hóa
            _notify(progress_callback, 10 + percent * 0.9, message)

        header = encrypt_file(
            input_path=tar_path,
            output_path=output_path,
            key=key,
            mode=mode,
            chunk_size=chunk_size,
            progress_callback=inner_progress,
        )
    finally:
        if tar_path.exists():
            tar_path.unlink()

    _notify(progress_callback, 100, "Đã mã hóa thư mục thành công.")
    return header


def decrypt_directory(
    input_path: str | Path,
    output_dir: str | Path,
    key: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: ProgressCallback = None,
) -> FileHeader:
    """Giải mã 1 file .aes (được tạo bởi encrypt_directory) rồi giải nén ra thư mục."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    tmp_fd, tmp_name = tempfile.mkstemp(prefix="aes_dir_dec_", suffix=".tar")
    os.close(tmp_fd)
    tar_path = Path(tmp_name)

    try:
        def inner_progress(percent: float, message: str) -> None:
            _notify(progress_callback, percent * 0.9, message)

        header = decrypt_file(
            input_path=input_path,
            output_path=tar_path,
            key=key,
            chunk_size=chunk_size,
            progress_callback=inner_progress,
        )

        _notify(progress_callback, 95, "Đang giải nén thư mục...")
        with tarfile.open(tar_path, "r") as tar:
            tar.extractall(str(output_dir), filter="data")
    finally:
        if tar_path.exists():
            tar_path.unlink()

    _notify(progress_callback, 100, "Đã giải mã và giải nén thư mục thành công.")
    return header

__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "ProgressCallback",
    "FileProcessorError",
    "FileFormatError",
    "FileHeader",
    "HEADER_STRUCT",
    "build_header",
    "parse_header",
    "read_header_from_stream",
    "read_header_from_path",
    "suggest_encrypted_output_path",
    "suggest_decrypted_output_path",
    "inspect_encrypted_file",
    "encrypt_file",
    "decrypt_file",
    "collect_files_from_paths",
    "encrypt_paths",
    "decrypt_paths",
    "encrypt_directory",   
    "decrypt_directory",  
    "BatchItemResult",
]
