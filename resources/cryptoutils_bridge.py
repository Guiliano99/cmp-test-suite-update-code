# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Hash algorithms, MACs and key derivation of `cryptoutils-py`, with the exceptions of the test suite.

Only the exceptions are translated here, the algorithms and the checks are in `cryptoutils-py`.
"""

from contextlib import contextmanager
from typing import Iterator, Optional, Union

from cryptography.hazmat.primitives import hashes
from cryptoutils_py import alg_ids, digestutils, macutils, mechanisms, primitives
from cryptoutils_py import exceptions as cu_exceptions
from keyutils_py.exceptions import BadAsn1Data as KeyUtilsBadAsn1Data
from keyutils_py.oids import hash_name_to_instance as _hash_name_to_instance
from pyasn1.type import univ
from pyasn1_alt_modules import rfc8018, rfc9480

from resources.asn1utils import try_decode_pyasn1
from resources.exceptions import BadAlg, BadAsn1Data, SystemFailure


@contextmanager
def _suite_exceptions() -> Iterator[None]:
    """Raise the exceptions of the test suite, for an `AlgorithmIdentifier` that `cryptoutils-py` refuses."""
    try:
        yield
    except KeyUtilsBadAsn1Data as err:
        raise BadAsn1Data(str(err), overwrite=True) from err
    except cu_exceptions.SystemFailure as err:
        raise SystemFailure(str(err)) from err
    except cu_exceptions.KeyUtilsError as err:
        raise BadAlg(str(err)) from err


@contextmanager
def _value_error() -> Iterator[None]:
    """Raise a `ValueError`, for a name that `cryptoutils-py` does not know."""
    try:
        yield
    except cu_exceptions.BadAlg as err:
        raise ValueError(str(err)) from err


def compute_hash(alg_name: str, data: bytes) -> bytes:
    """Compute the hash of the data, for a name such as `sha256`.

    :raises ValueError: If the hash algorithm is not supported.
    """
    with _value_error():
        return digestutils.compute_digest(alg_name, data)


def hash_name_to_instance(alg_name: str) -> hashes.HashAlgorithm:
    """Return the `cryptography` instance for a name such as `sha256`.

    :raises ValueError: If the hash algorithm is not supported.
    """
    return _hash_name_to_instance(alg_name)


def sha_alg_name_to_oid(hash_name: str) -> univ.ObjectIdentifier:
    """Return the OID for a name such as `sha256`.

    :raises ValueError: If the hash algorithm is not supported.
    """
    return digestutils.sha_alg_name_to_oid(hash_name.strip())


def prepare_sha_alg_id(hash_alg: str, in_rsa_params: bool = False) -> rfc9480.AlgorithmIdentifier:
    """Prepare the `AlgorithmIdentifier` of a hash algorithm, with NULL only inside RSA parameters (RFC 4055).

    :raises ValueError: If the hash algorithm is not supported.
    """
    with _value_error():
        return digestutils.prepare_digest_alg_id(hash_alg, in_rsa_params=in_rsa_params)


def get_hash_from_alg_id(alg_id: rfc9480.AlgorithmIdentifier) -> Optional[str]:
    """Return the hash that a hash or signature `AlgorithmIdentifier` names, or `None` if it names none.

    :raises BadAlg: If the algorithm is unknown or its parameters are invalid.
    :raises BadAsn1Data: If the parameters cannot be decoded.
    """
    with _suite_exceptions():
        return digestutils.get_digest_name_from_alg_id(alg_id)


def validate_hash_alg_id(alg_id: rfc9480.AlgorithmIdentifier) -> str:
    """Return the name of a hash `AlgorithmIdentifier`. An OID of a signature algorithm is refused.

    :raises BadAlg: If the algorithm is no hash or its parameters are invalid.
    """
    with _suite_exceptions():
        return digestutils.validate_digest_alg_id(alg_id)


def prepare_pbkdf2_alg_id(
    salt: bytes, iterations: int, key_length: int = 32, hash_alg: str = "sha256"
) -> rfc9480.AlgorithmIdentifier:
    """Prepare the PBKDF2 `AlgorithmIdentifier`.

    :raises ValueError: If there is no HMAC with the hash algorithm.
    """
    with _value_error():
        return alg_ids.prepare_pbkdf2_alg_id(salt, iterations, key_length, hash_alg.lower())


def compute_pbkdf2_from_parameter(parameters: Union[univ.Any, rfc8018.PBKDF2_params], key: bytes) -> bytes:
    """Derive a key with the structure or the encoded `PBKDF2_params`, of the length that `keyLength` names.

    :raises BadAlg: If the parameters are invalid or the `prf` is no HMAC.
    :raises BadAsn1Data: If the parameters cannot be decoded.
    :raises SystemFailure: If the salt is not `specified`.
    """
    if not isinstance(parameters, rfc8018.PBKDF2_params):
        parameters, rest = try_decode_pyasn1(parameters, rfc8018.PBKDF2_params())
        if rest != b"":
            raise BadAsn1Data("PBKDF2_params")
    if not parameters["keyLength"].isValue:
        raise BadAlg("The `keyLength` of the `PBKDF2_params` is absent.")

    alg_id = rfc9480.AlgorithmIdentifier()
    alg_id["algorithm"] = rfc8018.id_PBKDF2
    alg_id["parameters"] = parameters
    with _suite_exceptions():
        return mechanisms.compute_kdf_with_alg_id(alg_id, key, int(parameters["keyLength"]))


def compute_mac_with_alg_id(
    alg_id: rfc9480.AlgorithmIdentifier, key: bytes, data: bytes, transaction_id: Optional[bytes] = None
) -> bytes:
    """Compute the MAC value that the `AlgorithmIdentifier` names.

    :param alg_id: The `AlgorithmIdentifier` of the MAC, with its parameters.
    :param key: The MAC key, the password for PBMAC1 and PasswordBasedMac, or the shared secret for DHBasedMac and
    the KEM-based MAC.
    :param data: The data to authenticate.
    :param transaction_id: The `transactionID` of the PKIMessage, only for the KEM-based MAC.
    :raises BadAlg: If the algorithm is no MAC, or the parameters or the length of the key do not fit it.
    :raises BadAsn1Data: If the parameters cannot be decoded.
    :raises SystemFailure: If the salt of PBKDF2 is not `specified`.
    """
    with _suite_exceptions():
        return mechanisms.compute_mac_with_alg_id(alg_id, key, data, transaction_id=transaction_id)


def prepare_mac_alg_id(name: str, **options) -> rfc9480.AlgorithmIdentifier:
    """Prepare the `AlgorithmIdentifier` of HMAC, KMAC, AES-GMAC, PBMAC1, PasswordBasedMac or DHBasedMac.

    :param name: The name of the MAC, e.g., `hmac` or `aes256_gmac`.
    :param options: `hash_alg`, `salt`, `iterations`, `length` and `mac_alg`, as the MAC takes them.
    :raises ValueError: If the MAC or its hash algorithm is not supported.
    """
    with _value_error():
        return alg_ids.prepare_mac_alg_id(name, **options)


def prepare_kem_based_mac_alg_id(
    kem_context: Optional[bytes] = None, kdf: str = "kdf3", length: int = 32, hash_alg: str = "sha256"
) -> rfc9480.AlgorithmIdentifier:
    """Prepare the `AlgorithmIdentifier` of the KEM-based MAC (RFC 9810, Section 5.1.3.4), with HMAC.

    :param kem_context: The `kemContext`. Defaults to `None`, which leaves it out.
    :param kdf: The key derivation function: `hkdf`, `kdf2` or `kdf3`.
    :param length: The length of the MAC key in bytes.
    :param hash_alg: The hash algorithm of the key derivation function and the HMAC.
    :raises ValueError: If the key derivation function or the hash algorithm is not supported.
    """
    with _value_error():
        return alg_ids.prepare_kem_based_mac_alg_id(kem_context, kdf=kdf, length=length, hash_alg=hash_alg)


def expand_basekey(owf: str, basekey: bytes, length: int) -> bytes:
    """Cut or expand the key to the length, as RFC 9810, Section 5.1.3.1 does it for the base key.

    :raises ValueError: If the one-way function is not supported.
    """
    with _value_error():
        return macutils.expand_basekey(owf, basekey, length)


def compute_hkdf(hash_alg: str, key_material: bytes, length: int, info: bytes = b"") -> bytes:
    """Derive a key with HKDF, without a salt.

    :raises ValueError: If the hash algorithm is not supported.
    """
    with _value_error():
        return primitives.compute_hkdf(hash_alg, key_material, length, info)


def get_password_salt(alg_id: rfc9480.AlgorithmIdentifier) -> bytes:
    """Return the salt of PBMAC1, PasswordBasedMac or PBKDF2.

    :raises BadAlg: If the parameters are invalid.
    :raises BadAsn1Data: If the parameters cannot be decoded.
    :raises SystemFailure: If the salt is not `specified`.
    """
    with _suite_exceptions():
        return mechanisms.get_password_salt(alg_id)


def same_mac_alg(
    first: rfc9480.AlgorithmIdentifier, second: rfc9480.AlgorithmIdentifier, *, same_salt: bool, allow_null: bool
) -> bool:
    """Return whether both identifiers name the same MAC with the same parameters.

    :raises BadAlg: If the algorithm is no MAC.
    :raises BadAsn1Data: If the parameters cannot be decoded.
    """
    with _suite_exceptions():
        return mechanisms.is_same_mac_alg(first, second, same_salt=same_salt, allow_null=allow_null)
