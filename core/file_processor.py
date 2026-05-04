from __future__ import annotations

"""Chunk-based file encryption/decryption for large files."""

import os
from pathlib import Path
import tempfile
from typing import Callable, Optional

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
]
