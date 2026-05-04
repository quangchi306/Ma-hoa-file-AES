from __future__ import annotations

"""Encrypted file header format for AES File Encryptor.

Version 2 header layout, big-endian:
- magic:         4 bytes  -> b'AESF'
- version:       1 byte   -> 2
- mode:          1 byte   -> 1=ECB, 2=CBC, 3=CFB, 4=OFB
- key_bits:      2 bytes  -> 128/192/256
- original_size: 8 bytes  -> plaintext size before encryption
- iv:            16 bytes -> all zero for ECB
- payload:       ciphertext bytes
"""

from dataclasses import dataclass
from pathlib import Path
import struct
from typing import BinaryIO

from .aes_engine import BLOCK_SIZE, MODES_REQUIRING_IV, VALID_AES_MODES, validate_mode

FILE_MAGIC = b"AESF"
FILE_VERSION = 2
HEADER_STRUCT = struct.Struct(">4sBBHQ16s")
MODE_TO_CODE = {"ECB": 1, "CBC": 2, "CFB": 3, "OFB": 4}
CODE_TO_MODE = {value: key for key, value in MODE_TO_CODE.items()}
ZERO_IV = b"\x00" * BLOCK_SIZE


class FileFormatError(Exception):
    """Raised when the encrypted file header is malformed."""


@dataclass(slots=True)
class FileHeader:
    mode: str
    key_size_bits: int
    original_size: int
    iv: bytes


def build_header(mode: str, key_size_bits: int, original_size: int, iv: bytes | None) -> bytes:
    normalized_mode = validate_mode(mode)
    if key_size_bits not in {128, 192, 256}:
        raise FileFormatError("Key size in header must be 128, 192, or 256 bits.")
    if original_size < 0:
        raise FileFormatError("Original file size cannot be negative.")

    if normalized_mode == "ECB":
        header_iv = ZERO_IV
    else:
        if iv is None or len(iv) != BLOCK_SIZE:
            raise FileFormatError(f"{normalized_mode} mode header requires a 16-byte IV.")
        header_iv = iv

    return HEADER_STRUCT.pack(
        FILE_MAGIC,
        FILE_VERSION,
        MODE_TO_CODE[normalized_mode],
        key_size_bits,
        original_size,
        header_iv,
    )


def parse_header(raw_header: bytes) -> FileHeader:
    if len(raw_header) != HEADER_STRUCT.size:
        raise FileFormatError("Encrypted file header size is invalid.")

    magic, version, mode_code, key_size_bits, original_size, iv = HEADER_STRUCT.unpack(raw_header)
    if magic != FILE_MAGIC:
        raise FileFormatError("Not a valid encrypted AES project file.")
    if version != FILE_VERSION:
        raise FileFormatError("Unsupported encrypted file version.")
    if mode_code not in CODE_TO_MODE:
        raise FileFormatError("Unknown AES mode in file header.")
    if key_size_bits not in {128, 192, 256}:
        raise FileFormatError("Invalid key size in file header.")

    mode = CODE_TO_MODE[mode_code]
    if mode not in VALID_AES_MODES:
        raise FileFormatError("Unsupported AES mode in file header.")
    if mode == "ECB":
        iv = ZERO_IV
    elif len(iv) != BLOCK_SIZE:
        raise FileFormatError(f"{mode} mode requires a 16-byte IV in file header.")

    return FileHeader(mode=mode, key_size_bits=key_size_bits, original_size=original_size, iv=iv)


def read_header_from_stream(stream: BinaryIO) -> FileHeader:
    raw_header = stream.read(HEADER_STRUCT.size)
    return parse_header(raw_header)


def read_header_from_path(path: str | Path) -> FileHeader:
    with Path(path).open("rb") as stream:
        return read_header_from_stream(stream)


__all__ = [
    "FILE_MAGIC",
    "FILE_VERSION",
    "HEADER_STRUCT",
    "MODE_TO_CODE",
    "CODE_TO_MODE",
    "ZERO_IV",
    "FileHeader",
    "FileFormatError",
    "build_header",
    "parse_header",
    "read_header_from_stream",
    "read_header_from_path",
]
