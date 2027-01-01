# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""The cryptographic functions of `cryptoutils-py`, with the exceptions of the test suite.

Only the exceptions are translated here, the algorithms and the checks are in `cryptoutils-py`.
"""

from contextlib import contextmanager
from typing import Iterator, Optional, Tuple, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey, EllipticCurvePublicKey
from cryptoutils_py import alg_ids, digestutils, kek, keyops, macutils, mechanisms, primitives
from cryptoutils_py import exceptions as cu_exceptions
from keyutils_py.exceptions import BadAsn1Data as KeyUtilsBadAsn1Data
from keyutils_py.exceptions import InvalidKeyData as KeyUtilsInvalidKeyData
from keyutils_py.oids import hash_name_to_instance as _hash_name_to_instance
from pyasn1.type import univ
from pyasn1_alt_modules import rfc8018, rfc9480

from resources.asn1utils import try_decode_pyasn1
from resources.exceptions import BadAlg, BadAsn1Data, InvalidKeyData, SystemFailure
from resources.oidutils import KM_KW_ALG
from resources.typingutils import ECDHPrivateKey, ECDHPublicKey


@contextmanager
def _suite_exceptions() -> Iterator[None]:
    """Raise the exceptions of the test suite, for an `AlgorithmIdentifier` that `cryptoutils-py` refuses."""
    try:
        yield
    except KeyUtilsBadAsn1Data as err:
        raise BadAsn1Data(str(err), overwrite=True) from err
    except KeyUtilsInvalidKeyData as err:
        raise InvalidKeyData(str(err)) from err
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
        return alg_ids.prepare_kem_based_mac_alg_id(kem_context, kdf=kdf, length=length, hash_alg=hash_alg.lower())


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


def prepare_kdf_alg_id(
    kdf_name: str, salt: Optional[bytes] = None, iterations: int = 100000, *, length: int = 32, hash_alg: str = "sha256"
) -> rfc9480.AlgorithmIdentifier:
    """Prepare the `AlgorithmIdentifier` of `hkdf`, `kdf2`, `kdf3` or `pbkdf2`.

    :raises ValueError: If the key derivation function or the hash algorithm is not supported.
    """
    with _value_error():
        return alg_ids.prepare_kdf_alg_id(kdf_name, salt, iterations, length=length, hash_alg=hash_alg.lower())


def compute_kdf_with_alg_id(
    alg_id: rfc9480.AlgorithmIdentifier, secret: bytes, length: int, info: bytes = b""
) -> bytes:
    """Derive a key with the key derivation function that the `AlgorithmIdentifier` names.

    :param alg_id: The `AlgorithmIdentifier` of HKDF, KDF2, KDF3 or PBKDF2.
    :param secret: The shared secret, or the password for PBKDF2.
    :param length: The length of the derived key in bytes.
    :param info: The context information. PBKDF2 takes none.
    :raises BadAlg: If the algorithm is no key derivation function or its parameters are invalid.
    :raises BadAsn1Data: If the parameters cannot be decoded.
    :raises SystemFailure: If the salt of PBKDF2 is not `specified`.
    """
    with _suite_exceptions():
        return mechanisms.compute_kdf_with_alg_id(alg_id, secret, length, info)


def compute_ecdh(
    private_key: ECDHPrivateKey, public_key: Union[ECDHPublicKey, rfc9480.CMPCertificate], use_cofactor: bool = False
) -> bytes:
    """Compute the shared secret of ECDH, X25519 or X448, without a key derivation function.

    :raises ValueError: If the keys do not fit together.
    :raises NotImplementedError: If the cofactor is used with X25519 or X448.
    """
    with _suite_exceptions():
        return keyops.compute_ecdh(private_key, public_key, use_cofactor=use_cofactor)


def _check_wrap_without_padding(wrap_alg_id: rfc9480.AlgorithmIdentifier) -> None:
    """Refuse every key wrap algorithm but the AES key wrap without padding, the only one that the test suite uses.

    :raises BadAlg: If it is another key wrap algorithm.
    """
    if wrap_alg_id["algorithm"] not in KM_KW_ALG:
        raise BadAlg(f"The key wrap algorithm is not supported: {wrap_alg_id['algorithm']}.")


def derive_kari_kek(
    key_enc_alg: rfc9480.AlgorithmIdentifier,
    private_key: ECDHPrivateKey,
    public_key: Union[ECDHPublicKey, rfc9480.CMPCertificate],
    ukm: Optional[bytes] = None,
) -> bytes:
    """Derive the key encryption key of a `KeyAgreeRecipientInfo` (RFC 5753 and RFC 8418).

    For ECMQV this is the side of the recipient, the sender uses `derive_kari_mqv_sender_kek`.

    :param key_enc_alg: The `keyEncryptionAlgorithm`, with the key wrap algorithm as its parameters.
    :param private_key: The own private key.
    :param public_key: The public key of the other side, or its certificate.
    :param ukm: The `ukm` field. For ECMQV, the encoded `MQVuserKeyingMaterial`.
    :raises BadAlg: If the algorithm is not supported or does not fit the private key.
    :raises BadAsn1Data: If the parameters or the `ukm` of ECMQV cannot be decoded, or the `ukm` is absent there.
    :raises InvalidKeyData: If a public key is malformed.
    :raises ValueError: If the keys do not fit together.
    """
    with _suite_exceptions():
        derived_key, wrap_alg_id = keyops.derive_kari_kek_with_key(key_enc_alg, private_key, public_key, ukm=ukm)
    _check_wrap_without_padding(wrap_alg_id)
    return derived_key


def derive_kari_mqv_sender_kek(
    key_enc_alg: rfc9480.AlgorithmIdentifier,
    private_key: EllipticCurvePrivateKey,
    public_key: Union[EllipticCurvePublicKey, rfc9480.CMPCertificate],
    added_ukm: Optional[bytes] = None,
    ephemeral_key: Optional[EllipticCurvePrivateKey] = None,
) -> Tuple[bytes, bytes]:
    """Derive the key encryption key of a `KeyAgreeRecipientInfo` with ECMQV, as the sender.

    :return: The key encryption key and the encoded `MQVuserKeyingMaterial` for the `ukm` field.
    :raises BadAlg: If the algorithm is not ECMQV or does not support the curve.
    :raises ValueError: If the keys do not fit together.
    """
    with _suite_exceptions():
        derived_key, wrap_alg_id, ukm = keyops.derive_kari_mqv_originator_kek(
            key_enc_alg, private_key, public_key, added_ukm=added_ukm, ephemeral_key=ephemeral_key
        )
    _check_wrap_without_padding(wrap_alg_id)
    return derived_key, ukm


def prepare_cmsori_for_kem_other_info(
    wrap_algorithm: rfc9480.AlgorithmIdentifier, kek_length: int, ukm: Optional[bytes] = None
) -> bytes:
    """Prepare the encoded `CMSORIforKEMOtherInfo`, the context information of a `KEMRecipientInfo` (RFC 9629).

    :raises BadAlg: If the length is outside 1 to 65535 or the `ukm` is too long.
    """
    with _suite_exceptions():
        return kek.prepare_cmsori_for_kem_other_info(wrap_algorithm, kek_length, ukm)


def encrypt_aes_cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Encrypt the data with AES-CBC and PKCS#7 padding."""
    return primitives.encrypt_aes_cbc(key, iv, data)


def decrypt_aes_cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Decrypt the data with AES-CBC and remove the PKCS#7 padding.

    :raises ValueError: If the key, the length of the data or the padding is invalid.
    """
    try:
        return primitives.decrypt_aes_cbc(key, iv, data)
    except cu_exceptions.IntegrityError as err:
        raise ValueError(str(err)) from err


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
