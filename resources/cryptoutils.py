# Copyright 2024 Siemens AG
# SPDX-FileCopyrightText: 2024 SPDX-FileCopyrightText:
#
# SPDX-License-Identifier: Apache-2.0

"""Functions and classes for cryptographic operations.

Provided primitives are: key generation, signing data, computing hashes, generating Certificate Signing Requests (CSRs),
signing CSRs, performing Diffie-Hellman (DH) key exchanges, and generating x509 certificates. The module leverages the
`cryptography` library to support various cryptographic primitives including RSA,
Elliptic Curve (EC), Ed25519, Ed448, DSA, and DH key types. The hash algorithms, MACs and password-based key derivation
are in `resources.cryptoutils_bridge`.
"""

import logging
from typing import Optional, Tuple, Union

from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa, x448, x25519
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from robot.api.deco import not_keyword

from pq_logic.keys.abstract_pq import PQKEMPublicKey, PQSignaturePrivateKey, PQSignaturePublicKey
from pq_logic.keys.abstract_stateful_hash_sig import PQHashStatefulSigPrivateKey, PQHashStatefulSigPublicKey
from pq_logic.keys.abstract_wrapper_keys import AbstractHybridRawPublicKey, KEMPrivateKey, KEMPublicKey
from pq_logic.keys.composite_kem import CompositeKEMPrivateKey, CompositeKEMPublicKey
from pq_logic.keys.composite_sig import CompositeSigPrivateKey, CompositeSigPublicKey
from pq_logic.keys.trad_kem_keys import DHKEMPublicKey, RSADecapKey, RSAEncapKey
from resources import convertutils
from resources.asn1_structures import KemCiphertextInfoAsn1
from resources.cryptoutils_bridge import hash_name_to_instance
from resources.data_objects import FixedSHAKE128, FixedSHAKE256
from resources.exceptions import BadAlg, InvalidKeyCombination
from resources.typingutils import ECDHPrivateKey, SignKey, VerifyKey


def sign_data(  # noqa D417 undocumented-param
    data: bytes,
    key: SignKey,
    hash_alg: Union[str, None, hashes.HashAlgorithm] = None,
    use_rsa_pss: bool = False,
    ctx: Union[bytes, str] = b"",
) -> bytes:
    """Sign `data` with a private key, using a specified hashing algorithm. Supports ECDSA, ED448, ED25519, RSA, DSA.

    Arguments:
    ---------
        - `data`: The data to be signed.
        - `key`: The private key object used to sign the data.
        - `hash_alg`: Hash algorithm for signing (e.g., "sha256"). If not given, use default algorithm for the key type.
        - `use_rsa_pss`: Whether to use RSA-PSS padding for RSA keys. Defaults to `False`.
        - `ctx`: Context data for the signature. Defaults to an empty byte sequence.
        (If a string begins with "0x", it will be interpreted as a hex.)

    Returns:
    -------
        - The computed signature as bytes.

    Raises:
    ------
        - `ValueError` if an unsupported key type is provided or if the required hash algorithm is not specified.

    Examples:
    --------
    | ${sig}= | Sign Data | ${data} | ${private_key} | sha256 |
    | ${sig}= | Sign Data | ${data} | ${private_key} | sha256 | use_rsa_pss=True |
    | ${sig}= | Sign Data | ${data} | ${private_key} | sha256 | use_rsa_pss=True | ctx=0x1234 |

    """
    ctx = convertutils.str_to_bytes(ctx)

    if isinstance(hash_alg, hashes.HashAlgorithm):
        pass
    elif hash_alg is not None:
        hash_alg = hash_name_to_instance(hash_alg)

    if isinstance(key, CompositeSigPrivateKey):
        return key.sign(data=data, use_pss=use_rsa_pss, ctx=ctx)

    if isinstance(
        key,
        (
            rsa.RSAPrivateKey,
            ec.EllipticCurvePrivateKey,
            ed25519.Ed25519PrivateKey,
            ed448.Ed448PrivateKey,
            dsa.DSAPrivateKey,
        ),
    ):
        return _sign_traditional_key(data, key, hash_alg, use_rsa_pss)
    if isinstance(key, (x25519.X25519PrivateKey, x448.X448PrivateKey)):
        raise ValueError(f"Key type '{type(key).__name__}' is not used for signing. It is used for key exchange.")

    if isinstance(key, PQHashStatefulSigPrivateKey):
        return key.sign(data)

    if isinstance(key, PQSignaturePrivateKey):
        # TODO maybe think about a better solution.
        hash_alg = key.check_hash_alg(hash_alg)
        return key.sign(data, hash_alg=hash_alg, ctx=ctx)

    raise ValueError(f"Unsupported private key type: {type(key).__name__}.")


def _sign_traditional_key(
    data: bytes,
    key: Union[
        rsa.RSAPrivateKey,
        ec.EllipticCurvePrivateKey,
        ed25519.Ed25519PrivateKey,
        ed448.Ed448PrivateKey,
        dsa.DSAPrivateKey,
    ],
    hash_alg: Optional[hashes.HashAlgorithm],
    use_pss: bool,
) -> bytes:
    """Sign data using a standalone private key."""
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return key.sign(data)

    if not hash_alg:
        raise ValueError(f"The {type(key).__name__} requires a hash algorithm.")

    if isinstance(key, rsa.RSAPrivateKey):
        if use_pss:
            return sign_data_rsa_pss(key, data, hash_alg.name.lower())
        return key.sign(data, padding.PKCS1v15(), hash_alg)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hash_alg))
    if isinstance(key, dsa.DSAPrivateKey):
        return key.sign(data, hash_alg)

    raise ValueError(f"Unsupported standalone key type: {type(key).__name__}.")


@not_keyword
def sign_data_rsa_pss(
    private_key: rsa.RSAPrivateKey,
    data: bytes,
    hash_alg: Optional[str] = None,
    salt_length: Optional[int] = None,
    second_hash_alg: Optional[str] = None,
) -> bytes:
    """Sign data using RSASSA-PSS with the specified hash algorithm and salt length.

    :param private_key: The RSA private key used for signing.
    :param data: The data to be signed.
    :param hash_alg: The name of the hash algorithm to use for PSS-Padding. Defaults to 'sha256'.
    :param salt_length: The length of the salt. Defaults to None.
    :param second_hash_alg: The name of the hash algorithm to use for the signature. Defaults to `None`.
    :return: The signature as a byte string.
    :raises ValueError: If the hash algorithm name is not supported.
    """
    if hash_alg in ["shake128", "shake256"]:
        return _sign_data_rsa_pss_shake(private_key, data, hash_alg, salt_length)

    hash_alg = "sha256" if hash_alg is None else hash_alg
    hash_algorithm = hash_name_to_instance(hash_alg)
    second_hash_algorithm = hash_name_to_instance(second_hash_alg) if second_hash_alg else hash_algorithm
    pss_padding = padding.PSS(mgf=padding.MGF1(hash_algorithm), salt_length=salt_length or hash_algorithm.digest_size)
    return private_key.sign(data=data, padding=pss_padding, algorithm=second_hash_algorithm)


def _sign_data_rsa_pss_shake(
    private_key: rsa.RSAPrivateKey,
    data: bytes,
    hash_alg: Optional[str] = None,
    salt_length: Optional[int] = None,
) -> bytes:
    """Sign data using RSASSA-PSS with the specified hash algorithm and salt length.

    :param private_key: The RSA private key used for signing.
    :param data: The data to be signed.
    :param hash_alg: The name of the hash algorithm to use for PSS-Padding. Defaults to 'sha256'.
    :param salt_length: The length of the salt. Defaults to None.
    :return: The signature as a byte string.
    :raises ValueError: If the hash algorithm name is not supported.
    """
    if hash_alg is None:
        hash_alg = "shake256"

    if hash_alg not in ["shake128", "shake256"]:
        raise ValueError(f"Unsupported hash algorithm: {hash_alg}. Only 'shake128' and 'shake256' are supported.")

    if hash_alg == "shake128":
        hash_for_signing = FixedSHAKE128.new(data)
    else:
        hash_for_signing = FixedSHAKE256.new(data)

    pem_data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    if salt_length is None:
        salt_length = hash_for_signing.digest_size

    pycrypto_key = RSA.import_key(pem_data)
    signer = pss.new(pycrypto_key, salt_bytes=salt_length)
    signature = signer.sign(hash_for_signing)  # type: ignore
    logging.info("RSA-PSS-%s Signature: %s", hash_alg, signature.hex())
    return signature


def verify_signature(  # noqa D417 undocumented-param
    public_key: Union[VerifyKey, PQSignaturePublicKey],
    signature: bytes,
    data: bytes,
    hash_alg: Optional[Union[str, hashes.HashAlgorithm]] = None,
    use_rsa_pss: bool = False,
    salt_length: Optional[int] = None,
    use_pre_hash: bool = False,
) -> None:
    """Verify a digital signature using the provided public key, data and hash algorithm.

    Supports: (ECDSA, ED448, ED25519, RSA, DSA).

    Arguments:
    ---------
        - `public_key`: The public key used to verify the signature.
        - `signature`: signature data.
        - `data`: The original data that was signed.
        - `hash_alg`: Name of the hash algorithm used for verification (e.g., "sha256"). If not specified, the default
                      algorithm for the given key type is used.
        - `use_rsa_pss`: Whether to use RSA-PSS padding for RSA keys. Defaults to `False`.
        - `salt_length`: Length of the salt for RSA-PSS padding. Defaults to the hash algorithm's digest size.

    Key Types and Verification:
        - `RSAPublicKey`: Verifies using PKCS1v15 padding and the provided hash algorithm.
        - `EllipticCurvePublicKey`: Verifies using ECDSA with the provided hash algorithm.
        - `Ed25519PublicKey` and `Ed448PublicKey`: Verifies without a hash algorithm.
        - `DSAPublicKey`: Verifies using the provided hash algorithm.
        - Unsupported key types (e.g., `X25519PublicKey`, `X448PublicKey`): Raises an error.
        - `PQSignaturePublicKey`: Verifies using the provided hash algorithm or `None`.

    Raises:
    ------
        - `InvalidSignature`: If the signature is invalid.
        - `ValueError`: If an unsupported key type is provided.

    Examples:
    --------
    | Verify Signature | ${public_key} | ${signature} | ${data} | sha256 |
    | Verify Signature | ${public_key} | ${signature} | ${data} |

    """
    if isinstance(public_key, PQSignaturePublicKey):
        # TODO maybe think about a better solution.
        hash_alg = public_key.check_hash_alg(hash_alg)
        public_key.verify(data=data, hash_alg=hash_alg, signature=signature, is_prehashed=use_pre_hash)

    elif isinstance(public_key, CompositeSigPublicKey):
        public_key.verify(signature=signature, data=data, use_pss=use_rsa_pss)
    elif isinstance(public_key, PQHashStatefulSigPublicKey):
        public_key.verify(data=data, signature=signature)

    else:
        if isinstance(hash_alg, hashes.HashAlgorithm):
            pass
        elif hash_alg is not None:
            hash_alg = hash_name_to_instance(hash_alg)

        _verify_trad_signature(
            public_key=public_key,  # type: ignore
            signature=signature,
            data=data,
            hash_alg=hash_alg,
            use_rsa_pss=use_rsa_pss,
            salt_length=salt_length,
        )


def _verify_trad_signature(
    public_key: Union[
        RSAPublicKey,
        ec.EllipticCurvePublicKey,
        ed25519.Ed25519PublicKey,
        ed448.Ed448PublicKey,
        dsa.DSAPublicKey,
    ],
    signature: bytes,
    data: bytes,
    hash_alg: Optional[hashes.HashAlgorithm],
    use_rsa_pss: bool = False,
    salt_length: Optional[int] = None,
) -> None:
    """Verify a digital signature using a standalone public key."""
    if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        public_key.verify(signature, data)
        return

    if not hash_alg:
        raise ValueError(f"The {type(public_key).__name__} requires a hash algorithm.")

    if isinstance(public_key, rsa.RSAPublicKey):
        if use_rsa_pss:
            public_key.verify(
                signature,
                data,
                padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=salt_length or hash_alg.digest_size),
                hash_alg,
            )
        else:
            public_key.verify(signature, data, padding=padding.PKCS1v15(), algorithm=hash_alg)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(hash_alg))
    elif isinstance(public_key, dsa.DSAPublicKey):
        public_key.verify(signature, data, hash_alg)

    elif isinstance(public_key, (x25519.X25519PublicKey, x448.X448PublicKey)):
        raise ValueError(
            f"Key type '{type(public_key).__name__}' is not used for signing or verifying signatures."
            f"It is used for key exchange."
        )
    else:
        raise BadAlg(f"Unsupported key type to verify a signature: {type(public_key).__name__}.")


def compute_encapsulation(  # noqa: D417 Missing argument descriptions in the docstring
    key: KEMPublicKey,
    other_key: Optional[ECDHPrivateKey] = None,
    key_length: int = 32,
    use_in_cms: bool = False,
) -> Tuple[bytes, bytes]:
    """Compute encapsulation for a key.

    Arguments:
    ---------
        - `key`: The key to encapsulate.
        - `other_key`: The other key to use for encapsulation. Defaults to `None`.
        - `key_length`: The length of the key in bytes. Defaults to `32`. (only used for RSA to \
        align with RFC9690. uses `KDF3` with `SHA-256`).
        - `use_in_cms`: Whether Composite-KEM07PublicKey encapsulation should be used in CMS \
        (uses HKDF instead of HMAC). Defaults to `False`.

    Returns:
    -------
        - The shared secret.
        - The ciphertext.

    Raises:
    ------
        - `InvalidKeyCombination`: If the composite key is RSA and the other key is not `None`.
        - `ValueError`: If the key type is unsupported.

    Examples:
    --------
    | ${shared_secret} ${ciphertext}= | Compute Encapsulation | ${key} |
    | ${shared_secret} | ${ciphertext}= | Compute Encapsulation | ${key} | ${other_key} |

    """
    if isinstance(key, RSAPublicKey):
        key = RSAEncapKey(key)

    if isinstance(key, RSAEncapKey):
        return key.encaps(
            use_oaep=False,
            ss_length=key_length,
        )
    if isinstance(key, AbstractHybridRawPublicKey):
        return key.encaps(private_key=other_key)
    if isinstance(key, CompositeKEMPublicKey):
        if isinstance(key.trad_key, RSAEncapKey) and other_key is not None:
            raise InvalidKeyCombination("Composite-KEM RSA can not be encapsulated with ECDH.")
        if isinstance(key.trad_key, RSAEncapKey):
            return key.encaps(use_in_cms=use_in_cms)
        return key.encaps(private_key=other_key, use_in_cms=use_in_cms)
    if isinstance(key, DHKEMPublicKey):
        return key.encaps(private_key=other_key)

    if isinstance(key, PQKEMPublicKey):
        if other_key is not None:
            raise InvalidKeyCombination("PQKEMPublicKey can not be encapsulated with ECDH.")
        return key.encaps()

    raise ValueError(f"Unsupported key type: {type(key).__name__}.")


def compute_decapsulation(  # noqa: D417 Missing argument descriptions in the docstring
    key: KEMPrivateKey,
    ciphertext: Union[bytes, KemCiphertextInfoAsn1],
    key_length: int = 32,
    use_in_cms: bool = False,
) -> bytes:
    """Compute decapsulation with a given ciphertext and private key.

    Arguments:
    ---------
        - `key`: The private key to use for decapsulation.
        - `ciphertext`: The ciphertext to decapsulate or a `KemCiphertextInfoAsn1` object.
        - `key_length`: The length of the key in bytes. (only used for RSA to align with RFC9690.) Defaults to `32`.
        (uses `KDF3` with `SHA-256`).
        - `use_in_cms`: Whether Composite-KEM07PrivateKey decapsulation should be used in CMS (uses \
        HKDF instead of HMAC). Defaults to `False`.

    Returns:
    -------
        - The shared secret.

    Raises:
    ------
        - `ValueError`: If the key type is invalid.

    Examples:
    --------
    | ${shared_secret} = | Compute Decapsulation | ${key} | ${ciphertext} |
    | ${shared_secret} = | Compute Decapsulation | ${key} | ${ciphertext} | 32 |

    """
    if isinstance(ciphertext, KemCiphertextInfoAsn1):
        ct = ciphertext["ciphertext"].asOctets()
    else:
        ct = ciphertext

    if isinstance(key, RSAPrivateKey):
        key = RSADecapKey(key)
    if isinstance(key, RSADecapKey):
        return key.decaps(
            ct=ct,
            use_oaep=False,
            ss_length=key_length,
        )
    if isinstance(key, CompositeKEMPrivateKey):
        return key.decaps(ct=ct, use_in_cms=use_in_cms)
    return key.decaps(ct)
