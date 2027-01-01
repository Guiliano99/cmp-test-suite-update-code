# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Utility functions for handling keys in PyASN1 format."""

import base64
import os
from typing import Optional, Tuple, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, x448, x25519
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from robot.api.deco import not_keyword

from pq_logic.keys.abstract_wrapper_keys import PQPrivateKey
from pq_logic.keys.xwing import XWingPrivateKey
from resources.cryptoutils_bridge import decrypt_aes_cbc, encrypt_aes_cbc

RawKeyType = Union[
    ed25519.Ed25519PrivateKey,
    ed448.Ed448PrivateKey,
    x25519.X25519PrivateKey,
    x448.X448PrivateKey,
    XWingPrivateKey,
    PQPrivateKey,
]


supported_keys = [
    b"X25519",
    b"X448",
    b"ED25519",
    b"ED448",
    b"RSA",
    b"EC",
]

CUSTOM_KEY_TYPES = [
    b"SNTRUP761",
    b"McEliece",
    b"SLH-DSA",
    b"COMPOSITE-SIG",
    b"COMPOSITE-KEM",
    b"FrodoKEM",
    b"XWING",
    b"ML-DSA",
    b"ML-KEM",
    b"RSA-KEM",
    b"CHEMPAT",
    b"BASE",
    b"PQ",
    b"XMSS",
    b"XMSSMT",
    b"HSS",
]

supported_keys += CUSTOM_KEY_TYPES


@not_keyword
def load_enc_key(password: str, data: bytes) -> bytes:
    """Load PEM formatted encrypted key.

    :param password: Password for decryption.
    :param data: PEM encoded encrypted key.
    :return: The decrypted_key in DER-encoded `OneAsymmetricKey` bytes.
    """
    lines = data.splitlines()

    # 1. Check the BEGIN line
    begin_line = lines[0].rstrip()
    if not (begin_line.startswith(b"-----BEGIN ") and begin_line.endswith(b" PRIVATE KEY-----")):
        raise ValueError(f"Invalid PEM format found in first line: {begin_line}")

    # 2. Skip a line if "Proc-Type:" is present
    idx = 1
    if lines[idx].startswith(b"Proc-Type:"):
        idx += 1  # if you want, also parse it to confirm "4,ENCRYPTED"

    # 3. Check the DEK-Info line
    if not lines[idx].startswith(b"DEK-Info:"):
        raise ValueError("Missing DEK-Info header")
    dek_info_line = lines[idx]
    idx += 1

    # Parse the DEK-Info line
    _, dek_info = dek_info_line.split(b": ", 1)
    algo, iv_hex = dek_info.split(b",")
    if algo not in [b"AES-256-CBC", b"AES-192-CBC", b"AES-128-CBC"]:
        raise ValueError(f"Unsupported encryption algorithm: {algo}")
    iv = bytes.fromhex(iv_hex.decode("utf-8"))
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes long")

    if idx < len(lines) and lines[idx].strip() == b"":
        idx += 1

    base64_lines = []
    while idx < len(lines):
        line = lines[idx]
        if line.startswith(b"-----END "):
            break
        base64_lines.append(line)
        idx += 1

    enc_data = base64.b64decode(b"".join(base64_lines))

    # 6. Decrypt with your derive_and_encrypt_key (which does both encryption/decryption)
    key_data, _ = derive_and_encrypt_key(password=password, data=enc_data, decrypt=True, iv=iv)
    return key_data


@not_keyword
def derive_and_encrypt_key(
    password: str, data: bytes, decrypt: bool, iv: Optional[bytes] = None
) -> Tuple[bytes, bytes]:
    """Derive an encryption key using PBKDF2 and encrypts data using AES-CBC.

    :param password: Password to derive the encryption key.
    :param data: Data to encrypt.
    :param decrypt: Whether to decrypt or encrypt the data.
    :param iv: Optional initialization vector (IV). If None, a random IV is generated.
    :return: Tuple of (enc_data, iv).
    """
    if iv is None and decrypt:
        raise ValueError("For decryption must a `iv` be parsed.")

    if iv is None:
        iv = os.urandom(16)

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=iv,
        iterations=100_000,
    )
    enc_key = kdf.derive(password.encode("utf-8"))

    if decrypt:
        return decrypt_aes_cbc(key=enc_key, iv=iv, data=data), iv

    return encrypt_aes_cbc(key=enc_key, iv=iv, data=data), iv
