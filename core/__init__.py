"""Core backend package for AES File Encryptor."""

from .aes_engine import decrypt_bytes, encrypt_bytes, generate_random_key, parse_user_key
from .file_processor import decrypt_file, encrypt_file, inspect_encrypted_file

__all__ = [
    "decrypt_bytes",
    "encrypt_bytes",
    "generate_random_key",
    "parse_user_key",
    "decrypt_file",
    "encrypt_file",
    "inspect_encrypted_file",
]
