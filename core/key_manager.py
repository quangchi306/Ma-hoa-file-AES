from __future__ import annotations

"""Password-protected key storage using PBKDF2 + salt.

This module stores AES keys in a separate JSON key file protected by:
- PBKDF2-HMAC-SHA256 for key derivation
- AES-256-CBC for encrypting the key material
- HMAC-SHA256 for integrity and wrong-password detection
"""

from dataclasses import dataclass
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Optional

from Crypto.Cipher import AES as CryptoAES

from .aes_engine import (
    BLOCK_SIZE,
    InvalidKeyLengthError,
    generate_iv,
    pad_pkcs7,
    unpad_pkcs7,
    validate_key,
    validate_key_size_bits,
)

KEY_FILE_MAGIC = "AESKEY1"
KEY_FILE_VERSION = 1
DEFAULT_PBKDF2_ITERATIONS = 200_000
SALT_SIZE = 16
WRAP_KEY_SIZE = 32
MAC_KEY_SIZE = 32


class KeyManagerError(Exception):
    """Base exception for key storage operations."""


class KeyFileFormatError(KeyManagerError):
    """Raised when a key file is malformed or incompatible."""


class AuthenticationError(KeyManagerError):
    """Raised when the password is wrong or the key file is tampered with."""


@dataclass(slots=True)
class ProtectedKeyMetadata:
    key_size_bits: int
    iterations: int
    path: Optional[str] = None



def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")



def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))



def derive_key_from_password(password: str, salt: bytes, key_size_bits: int, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> bytes:
    """Derive an AES key directly from a password for testing or optional use."""
    validate_key_size_bits(key_size_bits)
    if not password:
        raise KeyManagerError("Password cannot be empty.")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=key_size_bits // 8)



def _derive_wrap_and_mac_keys(password: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    if not password:
        raise KeyManagerError("Password cannot be empty.")
    stretched = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=WRAP_KEY_SIZE + MAC_KEY_SIZE,
    )
    return stretched[:WRAP_KEY_SIZE], stretched[WRAP_KEY_SIZE:]



def generate_salt() -> bytes:
    return os.urandom(SALT_SIZE)



def save_protected_key(key: bytes, password: str, output_path: str | Path, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> ProtectedKeyMetadata:
    validate_key(key)
    if not password:
        raise KeyManagerError("Password cannot be empty.")

    salt = generate_salt()
    iv = generate_iv()
    wrap_key, mac_key = _derive_wrap_and_mac_keys(password, salt, iterations)

    cipher = CryptoAES.new(wrap_key, CryptoAES.MODE_CBC, iv=iv)
    ciphertext = cipher.encrypt(pad_pkcs7(key, BLOCK_SIZE))

    key_size_bits = len(key) * 8
    metadata_for_mac = (
        KEY_FILE_MAGIC.encode("utf-8")
        + KEY_FILE_VERSION.to_bytes(1, "big")
        + iterations.to_bytes(4, "big")
        + key_size_bits.to_bytes(2, "big")
        + salt
        + iv
        + ciphertext
    )
    mac = hmac.new(mac_key, metadata_for_mac, hashlib.sha256).digest()

    payload = {
        "magic": KEY_FILE_MAGIC,
        "version": KEY_FILE_VERSION,
        "iterations": iterations,
        "key_size_bits": key_size_bits,
        "salt": _b64e(salt),
        "iv": _b64e(iv),
        "ciphertext": _b64e(ciphertext),
        "hmac": _b64e(mac),
    }

    path = Path(output_path)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return ProtectedKeyMetadata(key_size_bits=key_size_bits, iterations=iterations, path=str(path))



def load_protected_key(input_path: str | Path, password: str) -> tuple[bytes, ProtectedKeyMetadata]:
    if not password:
        raise KeyManagerError("Password cannot be empty.")

    path = Path(input_path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise KeyFileFormatError(f"Unable to read key file: {exc}") from exc

    try:
        magic = payload["magic"]
        version = int(payload["version"])
        iterations = int(payload["iterations"])
        key_size_bits = int(payload["key_size_bits"])
        salt = _b64d(payload["salt"])
        iv = _b64d(payload["iv"])
        ciphertext = _b64d(payload["ciphertext"])
        mac = _b64d(payload["hmac"])
    except (KeyError, ValueError, TypeError) as exc:
        raise KeyFileFormatError(f"Malformed key file: {exc}") from exc

    if magic != KEY_FILE_MAGIC or version != KEY_FILE_VERSION:
        raise KeyFileFormatError("Unsupported key file format.")
    validate_key_size_bits(key_size_bits)
    if len(iv) != BLOCK_SIZE or len(salt) != SALT_SIZE:
        raise KeyFileFormatError("Invalid salt or IV length in key file.")
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise KeyFileFormatError("Encrypted key data length is invalid.")

    wrap_key, mac_key = _derive_wrap_and_mac_keys(password, salt, iterations)
    metadata_for_mac = (
        magic.encode("utf-8")
        + version.to_bytes(1, "big")
        + iterations.to_bytes(4, "big")
        + key_size_bits.to_bytes(2, "big")
        + salt
        + iv
        + ciphertext
    )
    expected_mac = hmac.new(mac_key, metadata_for_mac, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise AuthenticationError("Wrong password or key file was modified.")

    cipher = CryptoAES.new(wrap_key, CryptoAES.MODE_CBC, iv=iv)
    try:
        key = unpad_pkcs7(cipher.decrypt(ciphertext), BLOCK_SIZE)
    except Exception as exc:
        raise AuthenticationError("Unable to decrypt stored key.") from exc

    try:
        validate_key(key)
    except InvalidKeyLengthError as exc:
        raise KeyFileFormatError("Recovered key has invalid length.") from exc

    return key, ProtectedKeyMetadata(key_size_bits=key_size_bits, iterations=iterations, path=str(path))


__all__ = [
    "KEY_FILE_MAGIC",
    "KEY_FILE_VERSION",
    "DEFAULT_PBKDF2_ITERATIONS",
    "SALT_SIZE",
    "KeyManagerError",
    "KeyFileFormatError",
    "AuthenticationError",
    "ProtectedKeyMetadata",
    "derive_key_from_password",
    "generate_salt",
    "save_protected_key",
    "load_protected_key",
]
