# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Prepare AlgorithmIdentifier for various cryptographic operations.

This module does not need to be imported by the RF. We import is as first import:
from resources.prepare_alg_ids import prepare_alg_id

Inside the `certbuildutils` so that the `prepare_alg_id` can be used.
But this is only allowed to be used in that module, all other modules should use the `prepare_alg_ids.*`
for the import.


"""

import os
from typing import List, Optional, Union

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from pyasn1.codec.der import encoder
from pyasn1.type import tag, univ
from pyasn1.type.base import Asn1Item
from pyasn1_alt_modules import (
    rfc5480,
    rfc6664,
    rfc8017,
    rfc9480,
    rfc9481,
    rfc9629,
)
from robot.api.deco import keyword, not_keyword

from pq_logic.keys.composite_sig import CompositeSigPrivateKey
from resources import cryptoutils_bridge, oid_mapping
from resources.convertutils import str_to_bytes
from resources.cryptoutils_bridge import (
    hash_name_to_instance,
    prepare_sha_alg_id,
)
from resources.oidutils import (
    ALL_KNOWN_NAMES_2_OID,
    CURVE_NAMES_TO_INSTANCES,
    KEY_WRAP_NAME_2_OID,
    RSASSA_PSS_OID_2_NAME,
    SYMMETRIC_ENCR_ALG_NAME_2_OID,
)
from resources.typingutils import OptSecret, SignKey, Strint


@keyword(name="Prepare AlgorithmIdentifier")
def prepare_alg_id(  # Noqa: D417 undocumented params
    name_or_oid: str, value: Optional[Union[bytes, str, Asn1Item]] = None, fill_random_params: bool = False
) -> rfc9480.AlgorithmIdentifier:
    """Prepare an algorithm ID for use in a key.

    Arguments:
    ---------
        - `name_or_oid`: The name or OID of the algorithm.
        - `value`: The value to use for the algorithm. Defaults to `None`.
        - `fill_random_params`: The random parameters to use for the algorithm. Defaults to `False`.

    Returns:
    -------
        - The populated `AlgorithmIdentifier` structure.

    Raises:
    ------
        - ValueError: If both 'value' and 'fill_random_params' are provided.

    Examples:
    --------
    | ${alg_id} = | Prepare AlgorithmIdentifier | 1.2.840.113549.1.1.1 |
    | ${alg_id} = | Prepare AlgorithmIdentifier | 1.2.840.113549.1.1.1 |  0x5000 |
    | ${alg_id} = | Prepare AlgorithmIdentifier | ecdsa-sha256 |
    | ${alg_id} = | Prepare AlgorithmIdentifier | ecdsa-sha256 | fill_random_params=True |

    """
    alg_id = rfc9480.AlgorithmIdentifier()

    if value is not None and fill_random_params:
        raise ValueError("Only one of 'value' or 'fill_random_params' can be provided/set.")

    if "." in name_or_oid:
        alg_id["algorithm"] = univ.ObjectIdentifier(name_or_oid)
    else:
        alg_id["algorithm"] = ALL_KNOWN_NAMES_2_OID[name_or_oid]

    if value is not None:
        if isinstance(value, (bytes, str)):
            alg_id["parameters"] = univ.Any(str_to_bytes(value))
        else:
            alg_id["parameters"] = value

    elif fill_random_params:
        alg_id["parameters"] = univ.OctetString(os.urandom(16))

    return alg_id


@not_keyword
def get_all_supported_ecc_alg_ids() -> List[rfc9480.AlgorithmIdentifier]:
    """Get all supported ECC curves as AlgorithmIdentifiers."""
    alg_ids = []
    for curve in CURVE_NAMES_TO_INSTANCES.values():
        oid = getattr(ec.EllipticCurveOID(), curve.name.upper())
        oid = univ.ObjectIdentifier(oid.dotted_string)
        ec_params = rfc5480.ECParameters()
        ec_params["namedCurve"] = oid
        alg_id = prepare_alg_id(str(rfc6664.id_ecPublicKey), value=ec_params)
        alg_ids.append(alg_id)
    return alg_ids


###############################
# KDF AlgorithmIdentifier
###############################


# TODO: Update to use `otherSource` for salt. Allow two parameters for hash and recommendation checks.


@keyword(name="Prepare KDF AlgorithmIdentifier")
def prepare_kdf_alg_id(  # noqa D417 undocumented-param
    kdf_name: str,
    fill_rand_params: bool = False,
    salt: OptSecret = None,
    iterations: Strint = 100000,
    *,
    length: Strint = 32,
    hash_alg: str = "sha256",
) -> rfc9480.AlgorithmIdentifier:
    """Prepare an AlgorithmIdentifier for the specified KDF algorithm.

    Arguments:
    ---------
        - `kdf_name`: The name of the KDF algorithm (e.g., "hkdf-sha256", "kdf2-sha256", "kdf3-sha256").
        - `fill_rand_params`: Whether to fill the parameters field of the HKDF,KDF2,KDF3, AlgorithmIdentifier with
        random bytes. Defaults to `False`. (**MUST** be absent).
        - `salt`: The salt value for the KDF operation. Defaults to `None`.
                    (If not provided, a random 32-byte value will be generated.)
        - `iterations`: The number of iterations for the KDF operation. Defaults to `100000`.
        - `length`: The desired length of the derived key material. Defaults to `32`.
        - `hash_alg`: The hash algorithm to use for the KDF operation (e.g., "sha256").

    Returns:
    -------
        - The populated `AlgorithmIdentifier` structure.

    Raises:
    ------
        - ValueError: If the provided `kdf_name` is not supported (supported are 'hkdf', 'kdf2', 'kdf3', 'pbkdf2').

    Examples:
    --------
    | ${kdf_alg_id} = | Prepare KDF AlgorithmIdentifier | hkdf |  salt=0x12345678 | length=32 | hash_alg=sha256 |
    | ${kdf_alg_id} = | Prepare KDF AlgorithmIdentifier | kdf2 |
    | ${kdf_alg_id} = | Prepare KDF AlgorithmIdentifier | kdf3 |
    | ${kdf_alg_id} = | Prepare KDF AlgorithmIdentifier | pbkdf2 | salt=0x12345678 | iterations=1000 |

    """
    salt = None if salt is None else str_to_bytes(salt)
    kdf_alg_id = cryptoutils_bridge.prepare_kdf_alg_id(
        kdf_name, salt, int(iterations), length=int(length), hash_alg=hash_alg
    )
    if fill_rand_params and kdf_name != "pbkdf2":
        kdf_alg_id["parameters"] = os.urandom(32)
    return kdf_alg_id


@not_keyword
def prepare_wrap_alg_id(name: str, fill_rand_params: bool = False) -> rfc9629.KeyEncryptionAlgorithmIdentifier:
    """Prepare a KeyEncryptionAlgorithmIdentifier for the specified key wrap algorithm.

    :param name: The name of the key wrap algorithm (e.g., "aes-wrap", "aes-gcm-wrap").
    :param fill_rand_params: Whether to fill the parameters field of the KeyEncryptionAlgorithmIdentifier with
    random bytes. Defaults to `False`. (**MUST** be absent).
    :return: The populated KeyEncryptionAlgorithmIdentifier object.
    """
    key_enc_alg_id = rfc9629.KeyEncryptionAlgorithmIdentifier()
    wrap_oid = KEY_WRAP_NAME_2_OID[name]
    key_enc_alg_id["algorithm"] = wrap_oid
    if fill_rand_params:
        key_enc_alg_id["parameters"] = os.urandom(32)

    return key_enc_alg_id


@not_keyword
def prepare_symmetric_encr_alg_id(
    name: str, value: Optional[Union[str, bytes, Asn1Item]] = None, length: Optional[int] = None
) -> rfc9480.AlgorithmIdentifier:
    """Prepare an AlgorithmIdentifier for the specified symmetric encryption algorithm.

    :param name: The name of the symmetric encryption algorithm (e.g., "aes128_cbc", "aes256_cbc").
    :param value: The value to use for the algorithm. Defaults to `None`.
    :param length: The length of the key to use in bytes, to set the correct OID. Defaults to `None`.
    :return: The populated AlgorithmIdentifier object.
    """
    alg_id = rfc9480.AlgorithmIdentifier()

    if length is not None and name == "cbc":
        if length == 32:
            oid = rfc9481.id_aes256_CBC
        elif length == 24:
            oid = rfc9481.id_aes192_CBC
        else:
            oid = rfc9481.id_aes128_CBC

    elif length is not None and name != "cbc":
        raise NotImplementedError(f"Unsupported symmetric encryption algorithm: {name}")

    else:
        oid = SYMMETRIC_ENCR_ALG_NAME_2_OID[name]

    alg_id["algorithm"] = oid
    if value is not None and isinstance(value, (bytes, str)):
        alg_id["parameters"] = str_to_bytes(value)

    elif value is not None:
        alg_id["parameters"] = encoder.encode(value)

    return alg_id


###############################
# Hash AlgorithmIdentifier
###############################


###############################
# KEM AlgorithmIdentifier
###############################


###############################
# Signature AlgorithmIdentifier
###############################


@not_keyword
def prepare_rsa_pss_alg_id(
    hash_alg: str,
    salt_length: Optional[int] = None,
    add_params_rand_val: bool = False,
) -> rfc9480.AlgorithmIdentifier:
    """Prepare the `AlgorithmIdentifier` for RSASSA-PSS with the specified hash algorithm.

    :param hash_alg: A string representing the hash name (e.g., 'sha256', 'shake128').
    :param salt_length: The length of the salt.
    :param add_params_rand_val: If True, adds a random value to the `AlgorithmIdentifier` parameters.
    :return: A populated `AlgorithmIdentifier` instance.
    :raises ValueError: If the algorithm name is not supported.
    """
    alg_id = rfc9480.AlgorithmIdentifier()

    if hash_alg in ["shake128", "shake256"]:
        # `parameters` must be absent
        if add_params_rand_val:
            alg_id["parameters"] = univ.OctetString(os.urandom(16))

        if hash_alg == "shake128":
            oid = rfc9481.id_RSASSA_PSS_SHAKE128
        else:
            oid = rfc9481.id_RSASSA_PSS_SHAKE256

        alg_id["algorithm"] = oid
        return alg_id

    oid = rfc9481.id_RSASSA_PSS

    hash_algorithm = prepare_sha_alg_id(hash_alg, in_rsa_params=True)
    if add_params_rand_val:
        hash_algorithm["parameters"] = univ.OctetString(os.urandom(16))

    hash_inst = hash_name_to_instance(hash_alg)

    mgf_algorithm = rfc9480.AlgorithmIdentifier()
    mgf_algorithm["algorithm"] = rfc8017.id_mgf1
    mgf_algorithm["parameters"] = hash_algorithm

    pss_params = rfc8017.RSASSA_PSS_params()
    # Setting cloneValueFlag=True is necessary; otherwise, the structure will be deleted.
    pss_params["hashAlgorithm"] = hash_algorithm.subtype(
        explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0), cloneValueFlag=True
    )
    pss_params["maskGenAlgorithm"] = mgf_algorithm.subtype(
        explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1), cloneValueFlag=True
    )
    # 20 is the default for sha1.
    pss_params["saltLength"] = univ.Integer(value=salt_length or hash_inst.digest_size).subtype(
        explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 2)
    )

    alg_id["algorithm"] = oid
    alg_id["parameters"] = pss_params
    return alg_id


@keyword(name="Prepare Signature AlgorithmIdentifier")
def prepare_sig_alg_id(  # noqa D417 undocumented-param
    signing_key: SignKey,
    hash_alg: Optional[str] = "sha256",
    use_rsa_pss: bool = False,
    add_params_rand_val: bool = False,
    add_null: Optional[bool] = None,
) -> rfc9480.AlgorithmIdentifier:
    """Prepare the AlgorithmIdentifier for the signature algorithm based on the key and hash algorithm.

    If `use_rsa_pss` is `True`, configures RSA-PSS; otherwise, it selects the signature OID
    based on the signing key type and hash algorithm.

    Arguments:
    ---------
        - `signing_key`: The private key used for signing.
        - `hash_alg`: The hash algorithm to use. Defaults to `"sha256"`.
        (must be populated with the correct hash algorithm for PQ signature keys)
        - `use_rsa_pss`: Whether to use RSA-PSS for the signature algorithm. Defaults to `False`.
        - `add_params_rand_val`: Whether to add the `parameters` field with a random value. Defaults to `False`.
        (Or hash algorithm for RSA-PSS-SHA256) (**MUST** be absent)
        - `add_null`: Whether to add a `Null` value to the `parameters` field (will be added if \
        `None`for RSA if hash_alg is `SHA`). Defaults to `None`.

    Raises:
    ------
        - `ValueError`: If both `add_params_rand_val` and `add_null` are set.
        - `ValueError`: If the traditional key type is not supported with the given hash algorithm.

    Returns:
    -------
        - An `rfc9480.AlgorithmIdentifier` for the specified signing configuration.

    Examples:
    --------
    | ${alg_id}= | Prepare Signature AlgorithmIdentifier | signing_key=${private_key} |
    | ${alg_id}= | Prepare Signature AlgorithmIdentifier | signing_key=${private_key} | hash_alg="sha256" |
    | ${alg_id}= | Prepare Signature AlgorithmIdentifier | signing_key=${private_key} | \
    hash_alg="sha256" | use_rsa_pss=True |
    | ${alg_id}= | Prepare Signature AlgorithmIdentifier | signing_key=${private_key} | \
    use_rsa_pss=True | use_pre_hash=True |

    """
    alg_id = rfc9480.AlgorithmIdentifier()

    if isinstance(signing_key, CompositeSigPrivateKey):
        # means an expired key is used.
        domain_oid = signing_key.get_oid(use_pss=use_rsa_pss)
        alg_id["algorithm"] = domain_oid

    else:
        oid = oid_mapping.get_alg_oid_from_key_hash(key=signing_key, hash_alg=hash_alg, use_rsa_pss=use_rsa_pss)
        alg_id["algorithm"] = oid

        if oid in RSASSA_PSS_OID_2_NAME:
            if hash_alg is None:
                raise ValueError("Hash algorithm must be provided for RSASSA-PSS.")
            return prepare_rsa_pss_alg_id(hash_alg=hash_alg, add_params_rand_val=add_params_rand_val)

        if isinstance(signing_key, RSAPrivateKey):
            if add_null is None or add_null:
                alg_id["parameters"] = univ.Null("")

    if add_params_rand_val and add_null:
        raise ValueError("Only one of `add_params_rand_val` and `add_null` can be set.")

    if add_params_rand_val:
        alg_id["parameters"] = univ.OctetString(os.urandom(16))

    if add_null:
        alg_id["parameters"] = univ.Null("")

    return alg_id
