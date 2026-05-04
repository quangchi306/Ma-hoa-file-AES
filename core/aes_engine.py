from __future__ import annotations

"""Core AES byte encryption helpers using pycryptodome.

Supported features:
- AES-128 / AES-192 / AES-256
- ECB, CBC, CFB, OFB modes
- PKCS7 padding for block modes (ECB, CBC)
- No padding for stream-like modes (CFB, OFB)
"""

from dataclasses import dataclass
import hashlib
import os
from typing import Literal, Optional

from Crypto.Cipher import AES as CryptoAES

BLOCK_SIZE = 16
AESMode = Literal["ECB", "CBC", "CFB", "OFB"]
VALID_AES_MODES = ("ECB", "CBC", "CFB", "OFB")
VALID_KEY_SIZES_BITS = {128, 192, 256}
VALID_KEY_SIZES_BYTES = {16, 24, 32}
BLOCK_MODES = {"ECB", "CBC"}
STREAM_MODES = {"CFB", "OFB"}
MODES_REQUIRING_IV = {"CBC", "CFB", "OFB"}


class AESError(Exception):
    """Base exception for AES engine errors."""


class InvalidModeError(AESError):
    """Raised when an unsupported mode is requested."""


class InvalidKeyLengthError(AESError):
    """Raised when the AES key length is invalid."""


class InvalidIVError(AESError):
    """Raised when the IV is missing or malformed."""


class InvalidPaddingError(AESError):
    """Raised when PKCS7 padding is invalid."""


@dataclass(slots=True)
class EncryptionResult:
    ciphertext: bytes
    iv: Optional[bytes]
    mode: str
    key_size_bits: int


MODE_MAP = {
    "ECB": CryptoAES.MODE_ECB,
    "CBC": CryptoAES.MODE_CBC,
    "CFB": CryptoAES.MODE_CFB,
    "OFB": CryptoAES.MODE_OFB,
}


def validate_mode(mode: str) -> AESMode:
    if not isinstance(mode, str):
        raise InvalidModeError("AES mode must be a string.")
    normalized = mode.upper().strip()
    if normalized not in MODE_MAP:
        raise InvalidModeError("Supported AES modes are ECB, CBC, CFB, and OFB.")
    return normalized  # type: ignore[return-value]


def validate_key(key: bytes) -> None:
    if len(key) not in VALID_KEY_SIZES_BYTES:
        raise InvalidKeyLengthError("AES key must be exactly 16, 24, or 32 bytes.")


def validate_key_size_bits(key_size_bits: int) -> None:
    if key_size_bits not in VALID_KEY_SIZES_BITS:
        raise InvalidKeyLengthError("Key size must be 128, 192, or 256 bits.")


def validate_iv(iv: Optional[bytes], mode: str) -> None:
    normalized = validate_mode(mode)
    if normalized in MODES_REQUIRING_IV:
        if iv is None:
            raise InvalidIVError(f"{normalized} mode requires a 16-byte IV.")
        if len(iv) != BLOCK_SIZE:
            raise InvalidIVError("IV must be exactly 16 bytes.")
    else:
        if iv is not None:
            raise InvalidIVError("ECB mode does not use an IV.")


def pad_pkcs7(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    padding_len = block_size - (len(data) % block_size)
    return data + bytes([padding_len]) * padding_len


def unpad_pkcs7(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data:
        raise InvalidPaddingError("Input data is empty.")
    if len(data) % block_size != 0:
        raise InvalidPaddingError("Padded data length must be a multiple of block size.")

    padding_len = data[-1]
    if padding_len < 1 or padding_len > block_size:
        raise InvalidPaddingError("Invalid PKCS7 padding length.")

    padding = data[-padding_len:]
    if any(byte != padding_len for byte in padding):
        raise InvalidPaddingError("Invalid PKCS7 padding bytes.")

    return data[:-padding_len]


def generate_iv() -> bytes:
    return os.urandom(BLOCK_SIZE)


def generate_random_key(key_size_bits: int) -> bytes:
    validate_key_size_bits(key_size_bits)
    return os.urandom(key_size_bits // 8)


def create_cipher(key: bytes, mode: str, iv: Optional[bytes] = None):
    """Create a pycryptodome AES cipher object for a supported mode."""
    validate_key(key)
    normalized = validate_mode(mode)

    if normalized == "ECB":
        validate_iv(iv, normalized)
        return CryptoAES.new(key, CryptoAES.MODE_ECB)

    validate_iv(iv, normalized)
    if normalized == "CBC":
        return CryptoAES.new(key, CryptoAES.MODE_CBC, iv=iv)
    if normalized == "CFB":
        return CryptoAES.new(key, CryptoAES.MODE_CFB, iv=iv, segment_size=128)
    if normalized == "OFB":
        return CryptoAES.new(key, CryptoAES.MODE_OFB, iv=iv)

    raise InvalidModeError("Unsupported AES mode.")


def encrypt_bytes(data: bytes, key: bytes, mode: str = "CBC", iv: Optional[bytes] = None) -> EncryptionResult:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Data must be bytes-like.")
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("Key must be bytes-like.")

    raw_key = bytes(key)
    normalized_mode = validate_mode(mode)
    used_iv = None if normalized_mode == "ECB" else (iv or generate_iv())
    cipher = create_cipher(raw_key, normalized_mode, used_iv)

    plaintext = bytes(data)
    if normalized_mode in BLOCK_MODES:
        plaintext = pad_pkcs7(plaintext)

    ciphertext = cipher.encrypt(plaintext)
    return EncryptionResult(
        ciphertext=ciphertext,
        iv=used_iv,
        mode=normalized_mode,
        key_size_bits=len(raw_key) * 8,
    )


def decrypt_bytes(ciphertext: bytes, key: bytes, mode: str = "CBC", iv: Optional[bytes] = None) -> bytes:
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("Ciphertext must be bytes-like.")
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("Key must be bytes-like.")

    raw_key = bytes(key)
    normalized_mode = validate_mode(mode)
    raw_ciphertext = bytes(ciphertext)

    if normalized_mode in BLOCK_MODES and len(raw_ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length must be a multiple of 16 bytes for ECB/CBC.")

    cipher = create_cipher(raw_key, normalized_mode, iv)
    plaintext = cipher.decrypt(raw_ciphertext)

    if normalized_mode in BLOCK_MODES:
        return unpad_pkcs7(plaintext)
    return plaintext


def parse_user_key(user_input: str, key_size_bits: int) -> bytes:
    """Parse user key input.

    Supported inputs:
    - exact hex string of required length
    - text prefixed with `text:` (UTF-8 encoded, exact length required)
    - any other text: SHA-256 derived and truncated to requested size
    """
    validate_key_size_bits(key_size_bits)
    key_size_bytes = key_size_bits // 8
    text = user_input.strip()
    if not text:
        raise InvalidKeyLengthError("Key input cannot be empty.")

    if text.lower().startswith("hex:"):
        raw = bytes.fromhex(text[4:].strip())
        if len(raw) != key_size_bytes:
            raise InvalidKeyLengthError(f"Hex key must decode to {key_size_bytes} bytes.")
        return raw

    try:
        if len(text) == key_size_bytes * 2:
            raw = bytes.fromhex(text)
            if len(raw) == key_size_bytes:
                return raw
    except ValueError:
        pass

    if text.lower().startswith("text:"):
        raw = text[5:].encode("utf-8")
        if len(raw) != key_size_bytes:
            raise InvalidKeyLengthError(
                f"Text key after 'text:' must be exactly {key_size_bytes} bytes in UTF-8."
            )
        return raw

    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return digest[:key_size_bytes]


def key_to_hex(key: bytes) -> str:
    validate_key(key)
    return key.hex()


__all__ = [
    "AESError",
    "AESMode",
    "InvalidIVError",
    "InvalidKeyLengthError",
    "InvalidModeError",
    "InvalidPaddingError",
    "EncryptionResult",
    "BLOCK_SIZE",
    "VALID_AES_MODES",
    "VALID_KEY_SIZES_BITS",
    "VALID_KEY_SIZES_BYTES",
    "BLOCK_MODES",
    "STREAM_MODES",
    "MODES_REQUIRING_IV",
    "generate_iv",
    "generate_random_key",
    "pad_pkcs7",
    "unpad_pkcs7",
    "validate_key",
    "validate_iv",
    "validate_mode",
    "validate_key_size_bits",
    "create_cipher",
    "encrypt_bytes",
    "decrypt_bytes",
    "parse_user_key",
    "key_to_hex",
]
