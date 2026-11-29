# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Authoritative cryptographic algorithm, protocol, and software catalog for MockCA CBOMs."""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from pyasn1_alt_modules import rfc5990, rfc6664, rfc8018, rfc9480, rfc9481

from pq_logic.tmp_oids import (
    CHEMPAT_OID_2_NAME,
    COMPOSITE_KEM_OID_2_NAME,
    COMPOSITE_SIG_NAME_TO_OID,
    COMPOSITE_SIG_PREHASH_OID_2_HASH,
    FALCON_NAME_2_OID,
    FRODOKEM_NAME_2_OID,
    MCELIECE_NAME_2_OID,
    id_sntrup761,
)
from resources.oidutils import (
    AES_CBC_OID_2_NAME,
    AES_GCM_OID_2_NAME,
    AES_GMAC_OID_2_NAME,
    CURVE_OID_2_NAME,
    ECDSA_OID_2_NAME,
    HKDF_OID_2_NAME,
    HMAC_OID_2_NAME,
    KEY_WRAP_OID_2_NAME,
    KMAC_OID_2_NAME,
    ML_DSA_OID_2_NAME,
    ML_KEM_OID_2_NAME,
    PQ_STATEFUL_HASH_SIG_NAME_2_OID,
    RSA_OID_2_NAME,
    RSASSA_PSS_OID_2_NAME,
    SHA3_OID_2_NAME,
    SHA_OID_2_NAME,
    SLH_DSA_NAME_2_OID,
    SLH_DSA_PRE_HASH_NAME_2_OID,
    XWING_OID_STR,
    id_KemBasedMac,
)

# Exact subset of CycloneDX 1.7 cryptography-defs algorithmFamiliesEnum used by MockCA.
VALID_ALGORITHM_FAMILIES = frozenset(
    {
        "AES",
        "ECDH",
        "ECDSA",
        "EdDSA",
        "FFDH",
        "HKDF",
        "HMAC",
        "LMS",
        "ML-DSA",
        "ML-KEM",
        "PBKDF2",
        "PBMAC1",
        "RSAES-OAEP",
        "RSAES-PKCS1",
        "RSASSA-PKCS1",
        "RSASSA-PSS",
        "SHA-1",
        "SHA-2",
        "SHA-3",
        "SLH-DSA",
        "XMSS",
    }
)

# Exact subset of CycloneDX 1.7 cryptography-defs ellipticCurvesEnum used by MockCA.
CURVE_TO_CDX_ELLIPTIC_CURVE: Dict[str, str] = {
    "secp192r1": "secg/secp192r1",
    "prime192v1": "secg/secp192r1",
    "secp224r1": "secg/secp224r1",
    "prime224v1": "secg/secp224r1",
    "secp256r1": "secg/secp256r1",
    "prime256v1": "secg/secp256r1",
    "secp384r1": "secg/secp384r1",
    "secp521r1": "secg/secp521r1",
    "secp256k1": "secg/secp256k1",
    "brainpoolP160r1": "brainpool/brainpoolP160r1",
    "brainpoolP192r1": "brainpool/brainpoolP192r1",
    "brainpoolP224r1": "brainpool/brainpoolP224r1",
    "brainpoolP256r1": "brainpool/brainpoolP256r1",
    "brainpoolP320r1": "brainpool/brainpoolP320r1",
    "brainpoolP384r1": "brainpool/brainpoolP384r1",
    "brainpoolP512r1": "brainpool/brainpoolP512r1",
    "x25519": "other/Curve25519",
    "curve25519": "other/Curve25519",
    "x448": "other/Curve448",
    "curve448": "other/Curve448",
    "ed25519": "other/Ed25519",
    "edwards25519": "other/Ed25519",
    "ed448": "other/Ed448",
    "edwards448": "other/Ed448",
}

CURVE_CLASSICAL_SECURITY: Dict[str, int] = {
    "secp192r1": 96,
    "secp224r1": 112,
    "secp256r1": 128,
    "secp384r1": 192,
    "secp521r1": 256,
    "secp256k1": 128,
    "brainpoolP256r1": 128,
    "brainpoolP384r1": 192,
    "brainpoolP512r1": 256,
}


@dataclass(frozen=True)
class AlgorithmSpec:
    """Declarative specification for a cryptographic algorithm component.

    Attributes:
        bom_ref: Canonical CycloneDX bom-ref (e.g., ``alg:ml-kem-768``).
        name: Human-readable algorithm name.
        primitive: CycloneDX ``CryptoPrimitive`` string value.
        oid: Optional dotted ASN.1 Object Identifier string.
        algorithm_family: Optional CycloneDX 1.7 ``algorithmFamily`` enum value.
        parameter_set_identifier: Optional parameter set identifier string.
        elliptic_curve: Optional CycloneDX 1.7 ``ellipticCurve`` enum value.
        curve: Optional curve label for ``algorithmProperties.curve``.
        mode: Optional ``CryptoMode`` string value.
        padding: Optional ``CryptoPadding`` string value.
        crypto_functions: Tuple of ``CryptoFunction`` string values.
        classical_security_level: Optional classical bit security level.
        nist_quantum_security_level: Optional NIST PQC security category (1..5).
        depends_on: Tuple of component bom-refs this algorithm depends on (for combiners).
        properties: Extra ``(name, value)`` metadata pairs.
        providers: Tuple of software component bom-refs implementing this algorithm.

    """

    bom_ref: str
    name: str
    primitive: str
    oid: Optional[str] = None
    algorithm_family: Optional[str] = None
    parameter_set_identifier: Optional[str] = None
    elliptic_curve: Optional[str] = None
    curve: Optional[str] = None
    mode: Optional[str] = None
    padding: Optional[str] = None
    crypto_functions: Tuple[str, ...] = ()
    classical_security_level: Optional[int] = None
    nist_quantum_security_level: Optional[int] = None
    depends_on: Tuple[str, ...] = ()
    properties: Tuple[Tuple[str, str], ...] = ()
    providers: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ProtocolSpec:
    """Declarative specification for a MockCA protocol asset.

    Attributes:
        bom_ref: Canonical CycloneDX bom-ref (e.g., ``proto:cmp-v2-v3:issuing``).
        name: Human-readable protocol name.
        version: Protocol version string.
        endpoints: HTTP endpoints exposed by MockCA for this protocol.
        transport: Underlying transport and media type description.
        crypto_refs: Tuple of algorithm bom-refs associated with this protocol.
        properties: Extra ``(name, value)`` metadata pairs.

    """

    bom_ref: str
    name: str
    version: str
    endpoints: Tuple[str, ...]
    transport: str
    crypto_refs: Tuple[str, ...]
    properties: Tuple[Tuple[str, str], ...] = ()


@dataclass(frozen=True)
class SoftwareSpec:
    """Declarative specification for a software library or internal crypto module.

    Attributes:
        bom_ref: Canonical CycloneDX bom-ref (e.g., ``pkg:pypi/cryptography``).
        name: Package or library display name.
        package_name: PyPI package name for ``importlib.metadata`` lookup, if applicable.
        purl_type: PackageURL type (``pypi`` or ``generic``).
        description: Short description of the component's cryptographic role.

    """

    bom_ref: str
    name: str
    package_name: Optional[str]
    purl_type: str
    description: str


SW_CRYPTOGRAPHY = "pkg:pypi/cryptography"
SW_LIBOQS = "pkg:pypi/liboqs-python"
SW_PYCRYPTODOME = "pkg:pypi/pycryptodome"
SW_PYHSSLMS = "pkg:pypi/pyhsslms"
SW_TINYEC = "pkg:pypi/tinyec"
SW_PYASN1 = "pkg:pypi/pyasn1"
SW_PYASN1_ALT = "pkg:pypi/pyasn1-alt-modules"
SW_FLASK = "pkg:pypi/flask"
SW_OPENSSL = "pkg:generic/openssl"
SW_PQ_LOGIC = "pkg:generic/cmp-test-suite-pq-logic"


def normalize_alg_ref(name: str) -> str:
    """Normalize an algorithm identifier into a canonical ``alg:<slug>`` bom-ref."""
    slug = name.strip().lower().replace("_", "-").replace(" ", "-")
    return f"alg:{slug}"


def get_software_catalog() -> Dict[str, SoftwareSpec]:
    """Return the software dependencies participating in MockCA cryptography."""
    specs = [
        SoftwareSpec(
            bom_ref=SW_CRYPTOGRAPHY,
            name="cryptography",
            package_name="cryptography",
            purl_type="pypi",
            description="Classical X.509, RSA, ECDSA, EdDSA, ECDH, AES, HMAC, KDF, and hash primitives.",
        ),
        SoftwareSpec(
            bom_ref=SW_LIBOQS,
            name="liboqs-python",
            package_name="liboqs-python",
            purl_type="pypi",
            description="Post-quantum ML-DSA, ML-KEM, SLH-DSA, Falcon, FrodoKEM, Classic McEliece, XMSS/LMS.",
        ),
        SoftwareSpec(
            bom_ref=SW_PYCRYPTODOME,
            name="pycryptodome",
            package_name="pycryptodome",
            purl_type="pypi",
            description="Auxiliary symmetric and KMAC/SHAKE primitives.",
        ),
        SoftwareSpec(
            bom_ref=SW_PYHSSLMS,
            name="pyhsslms",
            package_name="pyhsslms",
            purl_type="pypi",
            description="Pure-Python HSS/LMS stateful hash-based signature verification and key handling.",
        ),
        SoftwareSpec(
            bom_ref=SW_TINYEC,
            name="tinyec",
            package_name="tinyec",
            purl_type="pypi",
            description="Elliptic curve math helpers for custom curves.",
        ),
        SoftwareSpec(
            bom_ref=SW_PYASN1,
            name="pyasn1",
            package_name="pyasn1",
            purl_type="pypi",
            description="ASN.1 BER/DER encoder and decoder for PKIX and CMP structures.",
        ),
        SoftwareSpec(
            bom_ref=SW_PYASN1_ALT,
            name="pyasn1-alt-modules",
            package_name="pyasn1-alt-modules",
            purl_type="pypi",
            description="RFC 5280, RFC 9480, RFC 9481, and RFC 9654 ASN.1 schemas.",
        ),
        SoftwareSpec(
            bom_ref=SW_FLASK,
            name="Flask",
            package_name="Flask",
            purl_type="pypi",
            description="HTTP transport framework serving MockCA CMP, OCSP, CRL, and CBOM endpoints.",
        ),
        SoftwareSpec(
            bom_ref=SW_OPENSSL,
            name="openssl",
            package_name=None,
            purl_type="generic",
            description="System OpenSSL CLI used when MockCA verification delegates to OpenSSL.",
        ),
        SoftwareSpec(
            bom_ref=SW_PQ_LOGIC,
            name="pq_logic",
            package_name=None,
            purl_type="generic",
            description=(
                "MockCA hybrid combiners (X-Wing, Composite Sig/KEM, Chempat) and pure-Python FIPS 203/204/205."
            ),
        ),
    ]
    return {spec.bom_ref: spec for spec in specs}


def _add_spec(catalog: Dict[str, AlgorithmSpec], oid_map: Dict[str, str], spec: AlgorithmSpec) -> None:
    """Insert an algorithm spec and index its OID if present."""
    if spec.algorithm_family is not None and spec.algorithm_family not in VALID_ALGORITHM_FAMILIES:
        raise ValueError(f"Unsupported CycloneDX 1.7 algorithmFamily: {spec.algorithm_family}")
    catalog[spec.bom_ref] = spec
    if spec.oid:
        oid_map.setdefault(spec.oid, spec.bom_ref)


def _populate_hashes_and_macs(catalog: Dict[str, AlgorithmSpec], oid_map: Dict[str, str]) -> None:
    """Populate hash, XOF, MAC, and KDF algorithms."""
    hash_meta = {
        "sha1": ("SHA-1", "SHA-1", 80, "hash", ("digest",)),
        "sha224": ("SHA-224", "SHA-2", 112, "hash", ("digest",)),
        "sha256": ("SHA-256", "SHA-2", 128, "hash", ("digest",)),
        "sha384": ("SHA-384", "SHA-2", 192, "hash", ("digest",)),
        "sha512": ("SHA-512", "SHA-2", 256, "hash", ("digest",)),
        "sha3_224": ("SHA3-224", "SHA-3", 112, "hash", ("digest",)),
        "sha3_256": ("SHA3-256", "SHA-3", 128, "hash", ("digest",)),
        "sha3_384": ("SHA3-384", "SHA-3", 192, "hash", ("digest",)),
        "sha3_512": ("SHA3-512", "SHA-3", 256, "hash", ("digest",)),
        "shake128": ("SHAKE128", "SHA-3", 128, "xof", ("digest",)),
        "shake256": ("SHAKE256", "SHA-3", 256, "xof", ("digest",)),
    }
    combined_hashes = dict(SHA_OID_2_NAME)
    combined_hashes.update(SHA3_OID_2_NAME)
    for oid, raw_name in combined_hashes.items():
        display, family, sec_lvl, primitive, funcs = hash_meta[raw_name]
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(display),
                name=display,
                primitive=primitive,
                oid=str(oid),
                algorithm_family=family,
                crypto_functions=funcs,
                classical_security_level=sec_lvl,
                providers=(SW_CRYPTOGRAPHY,),
            ),
        )

    for oid, raw_name in HMAC_OID_2_NAME.items():
        family = "HMAC"
        digest_part = raw_name.replace("hmac-", "")
        sec_lvl = 80 if digest_part == "sha1" else 128 if "224" in digest_part or "256" in digest_part else 192
        if "512" in digest_part:
            sec_lvl = 256
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="mac",
                oid=str(oid),
                algorithm_family=family,
                crypto_functions=("tag", "verify"),
                classical_security_level=sec_lvl,
                providers=(SW_CRYPTOGRAPHY,),
            ),
        )

    for oid, raw_name in KMAC_OID_2_NAME.items():
        sec_lvl = 128 if "128" in raw_name else 256
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="mac",
                oid=str(oid),
                parameter_set_identifier="128" if sec_lvl == 128 else "256",
                crypto_functions=("tag", "verify"),
                classical_security_level=sec_lvl,
                providers=(SW_PYCRYPTODOME, SW_CRYPTOGRAPHY),
            ),
        )

    for oid, raw_name in HKDF_OID_2_NAME.items():
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="kdf",
                oid=str(oid),
                algorithm_family="HKDF",
                crypto_functions=("keyderive",),
                classical_security_level=128 if "256" in raw_name or "224" in raw_name else 192,
                providers=(SW_CRYPTOGRAPHY,),
            ),
        )

    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:pbkdf2",
            name="PBKDF2",
            primitive="kdf",
            oid=str(rfc9481.id_PBKDF2),
            algorithm_family="PBKDF2",
            crypto_functions=("keyderive",),
            classical_security_level=128,
            providers=(SW_CRYPTOGRAPHY,),
        ),
    )

    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:password-based-mac",
            name="PasswordBasedMac",
            primitive="mac",
            oid=str(rfc9480.id_PasswordBasedMac),
            crypto_functions=("tag", "verify"),
            classical_security_level=128,
            properties=(("cmp:rfc", "RFC 4210 / RFC 9483"),),
            providers=(SW_CRYPTOGRAPHY,),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:pbmac1",
            name="PBMAC1",
            primitive="mac",
            oid=str(rfc8018.id_PBMAC1),
            algorithm_family="PBMAC1",
            crypto_functions=("tag", "verify"),
            classical_security_level=128,
            depends_on=("alg:pbkdf2",),
            providers=(SW_CRYPTOGRAPHY,),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:dh-based-mac",
            name="DHBasedMac",
            primitive="mac",
            oid=str(rfc9480.id_DHBasedMac),
            crypto_functions=("tag", "verify"),
            classical_security_level=128,
            providers=(SW_CRYPTOGRAPHY,),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:kem-based-mac",
            name="KEMBasedMac",
            primitive="mac",
            oid=str(id_KemBasedMac),
            crypto_functions=("tag", "verify"),
            properties=(("cmp:rfc", "RFC 9480 / KEM-based MAC"),),
            providers=(SW_CRYPTOGRAPHY, SW_PQ_LOGIC),
        ),
    )


def _populate_symmetric(catalog: Dict[str, AlgorithmSpec], oid_map: Dict[str, str]) -> None:
    """Populate AES CBC, GCM, GMAC, and Key Wrap algorithms."""
    for oid, raw_name in AES_CBC_OID_2_NAME.items():
        bits = 128 if "128" in raw_name else 192 if "192" in raw_name else 256
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=f"AES-{bits}-CBC",
                primitive="block-cipher",
                oid=str(oid),
                algorithm_family="AES",
                parameter_set_identifier=str(bits),
                mode="cbc",
                padding="pkcs7",
                crypto_functions=("encrypt", "decrypt"),
                classical_security_level=bits,
                providers=(SW_CRYPTOGRAPHY,),
            ),
        )

    for oid, raw_name in AES_GCM_OID_2_NAME.items():
        bits = 128 if "128" in raw_name else 192 if "192" in raw_name else 256
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=f"AES-{bits}-GCM",
                primitive="ae",
                oid=str(oid),
                algorithm_family="AES",
                parameter_set_identifier=str(bits),
                mode="gcm",
                crypto_functions=("encrypt", "decrypt"),
                classical_security_level=bits,
                providers=(SW_CRYPTOGRAPHY,),
            ),
        )

    for oid, raw_name in AES_GMAC_OID_2_NAME.items():
        bits = 128 if "128" in raw_name else 192 if "192" in raw_name else 256
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=f"AES-{bits}-GMAC",
                primitive="mac",
                oid=str(oid),
                algorithm_family="AES",
                parameter_set_identifier=str(bits),
                mode="gcm",
                crypto_functions=("tag", "verify"),
                classical_security_level=bits,
                providers=(SW_CRYPTOGRAPHY,),
            ),
        )

    for oid, raw_name in KEY_WRAP_OID_2_NAME.items():
        bits = 128 if "128" in raw_name else 192 if "192" in raw_name else 256
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=f"AES-{bits}-KW",
                primitive="key-wrap",
                oid=str(oid),
                algorithm_family="AES",
                parameter_set_identifier=str(bits),
                crypto_functions=("encrypt", "decrypt"),
                classical_security_level=bits,
                providers=(SW_CRYPTOGRAPHY,),
            ),
        )


def _populate_classical_asymmetric(catalog: Dict[str, AlgorithmSpec], oid_map: Dict[str, str]) -> None:
    """Populate classical signature, key agreement, and key transport algorithms."""
    # RSA signatures
    for oid, raw_name in RSA_OID_2_NAME.items():
        sec_lvl = 80 if "sha1" in raw_name else 112
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="signature",
                oid=str(oid),
                algorithm_family="RSASSA-PKCS1",
                padding="pkcs1v15",
                crypto_functions=("sign", "verify"),
                classical_security_level=sec_lvl,
                providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
            ),
        )

    for oid, raw_name in RSASSA_PSS_OID_2_NAME.items():
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="signature",
                oid=str(oid),
                algorithm_family="RSASSA-PSS",
                crypto_functions=("sign", "verify"),
                classical_security_level=112,
                providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
            ),
        )

    # RSA SPKI & Key Transport
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:rsa",
            name="RSA",
            primitive="pke",
            oid=str(rfc9481.rsaEncryption),
            algorithm_family="RSAES-PKCS1",
            padding="pkcs1v15",
            crypto_functions=("keygen", "encrypt", "decrypt", "sign", "verify"),
            classical_security_level=112,
            providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:rsaes-oaep",
            name="RSAES-OAEP",
            primitive="pke",
            oid=str(rfc9481.id_RSAES_OAEP),
            algorithm_family="RSAES-OAEP",
            padding="oaep",
            crypto_functions=("encrypt", "decrypt"),
            classical_security_level=112,
            providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
        ),
    )

    # ECDSA signatures
    for oid, raw_name in ECDSA_OID_2_NAME.items():
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="signature",
                oid=str(oid),
                algorithm_family="ECDSA",
                crypto_functions=("sign", "verify"),
                classical_security_level=128 if "256" in raw_name or "224" in raw_name else 192,
                providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
            ),
        )

    # Generic id-ecPublicKey + curve-specific ECDSA/ECDH entries
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:ec-public-key",
            name="EC Public Key",
            primitive="signature",
            oid=str(rfc6664.id_ecPublicKey),
            algorithm_family="ECDSA",
            crypto_functions=("keygen", "sign", "verify"),
            classical_security_level=128,
            providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
        ),
    )

    for oid, curve_name in CURVE_OID_2_NAME.items():
        cdx_curve = CURVE_TO_CDX_ELLIPTIC_CURVE.get(curve_name)
        sec_lvl = CURVE_CLASSICAL_SECURITY.get(curve_name, 128)
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=f"alg:ecdsa-{curve_name.lower()}",
                name=f"ECDSA ({curve_name})",
                primitive="signature",
                oid=str(oid),
                algorithm_family="ECDSA",
                elliptic_curve=cdx_curve,
                curve=curve_name,
                crypto_functions=("keygen", "sign", "verify"),
                classical_security_level=sec_lvl,
                providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
            ),
        )
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=f"alg:ecdh-{curve_name.lower()}",
                name=f"ECDH ({curve_name})",
                primitive="key-agree",
                algorithm_family="ECDH",
                elliptic_curve=cdx_curve,
                curve=curve_name,
                crypto_functions=("keygen", "keyderive"),
                classical_security_level=sec_lvl,
                providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
            ),
        )

    # Edwards & Montgomery curves
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:ed25519",
            name="Ed25519",
            primitive="signature",
            oid=str(rfc9481.id_Ed25519),
            algorithm_family="EdDSA",
            elliptic_curve="other/Ed25519",
            curve="Ed25519",
            crypto_functions=("keygen", "sign", "verify"),
            classical_security_level=128,
            providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:ed448",
            name="Ed448",
            primitive="signature",
            oid=str(rfc9481.id_Ed448),
            algorithm_family="EdDSA",
            elliptic_curve="other/Ed448",
            curve="Ed448",
            crypto_functions=("keygen", "sign", "verify"),
            classical_security_level=224,
            providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:x25519",
            name="X25519",
            primitive="key-agree",
            oid=str(rfc9481.id_X25519),
            algorithm_family="ECDH",
            elliptic_curve="other/Curve25519",
            curve="Curve25519",
            crypto_functions=("keygen", "keyderive"),
            classical_security_level=128,
            providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:x448",
            name="X448",
            primitive="key-agree",
            oid=str(rfc9481.id_X448),
            algorithm_family="ECDH",
            elliptic_curve="other/Curve448",
            curve="Curve448",
            crypto_functions=("keygen", "keyderive"),
            classical_security_level=224,
            providers=(SW_CRYPTOGRAPHY, SW_OPENSSL),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:esdh",
            name="Diffie-Hellman (ESDH)",
            primitive="key-agree",
            oid=str(rfc9481.id_alg_ESDH),
            algorithm_family="FFDH",
            crypto_functions=("keygen", "keyderive"),
            classical_security_level=112,
            providers=(SW_CRYPTOGRAPHY,),
        ),
    )


def _populate_post_quantum(catalog: Dict[str, AlgorithmSpec], oid_map: Dict[str, str]) -> None:
    """Populate NIST PQC, stateful hash-based, and additional PQ algorithms."""
    mldsa_levels = {"44": 2, "65": 3, "87": 5}
    for oid, raw_name in ML_DSA_OID_2_NAME.items():
        param = "44" if "44" in raw_name else "65" if "65" in raw_name else "87"
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="signature",
                oid=str(oid),
                algorithm_family="ML-DSA",
                parameter_set_identifier=param,
                crypto_functions=("keygen", "sign", "verify"),
                nist_quantum_security_level=mldsa_levels[param],
                providers=(SW_LIBOQS, SW_PQ_LOGIC),
            ),
        )

    mlkem_levels = {"512": 1, "768": 3, "1024": 5}
    for oid, raw_name in ML_KEM_OID_2_NAME.items():
        param = "512" if "512" in raw_name else "768" if "768" in raw_name else "1024"
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="kem",
                oid=str(oid),
                algorithm_family="ML-KEM",
                parameter_set_identifier=param,
                crypto_functions=("keygen", "encapsulate", "decapsulate"),
                nist_quantum_security_level=mlkem_levels[param],
                providers=(SW_LIBOQS, SW_PQ_LOGIC),
            ),
        )

    slh_combined = dict(SLH_DSA_NAME_2_OID)
    slh_combined.update(SLH_DSA_PRE_HASH_NAME_2_OID)
    for raw_name, oid in slh_combined.items():
        nist_lvl = 1 if "128" in raw_name else 3 if "192" in raw_name else 5
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name.upper(),
                primitive="signature",
                oid=str(oid),
                algorithm_family="SLH-DSA",
                parameter_set_identifier=raw_name.replace("slh-dsa-", ""),
                crypto_functions=("keygen", "sign", "verify"),
                nist_quantum_security_level=nist_lvl,
                providers=(SW_LIBOQS, SW_PQ_LOGIC),
            ),
        )

    for raw_name, oid in FALCON_NAME_2_OID.items():
        nist_lvl = 1 if "512" in raw_name else 5
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name,
                primitive="signature",
                oid=str(oid),
                parameter_set_identifier="512" if nist_lvl == 1 else "1024",
                crypto_functions=("keygen", "sign", "verify"),
                nist_quantum_security_level=nist_lvl,
                providers=(SW_LIBOQS,),
            ),
        )

    stateful_meta = {
        "hss": ("HSS-LMS", "LMS", SW_PYHSSLMS),
        "xmss": ("XMSS", "XMSS", SW_LIBOQS),
        "xmssmt": ("XMSS^MT", "XMSS", SW_LIBOQS),
    }
    for raw_name, oid in PQ_STATEFUL_HASH_SIG_NAME_2_OID.items():
        display, family, provider = stateful_meta[raw_name]
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(display),
                name=display,
                primitive="signature",
                oid=str(oid),
                algorithm_family=family,
                crypto_functions=("keygen", "sign", "verify"),
                nist_quantum_security_level=1,
                properties=(("cmp:stateful-signature", "true"),),
                providers=(provider, SW_PQ_LOGIC),
            ),
        )

    for raw_name, oid in FRODOKEM_NAME_2_OID.items():
        nist_lvl = 1 if "640" in raw_name else 3 if "976" in raw_name else 5
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name,
                primitive="kem",
                oid=str(oid),
                parameter_set_identifier=raw_name.replace("frodokem-", ""),
                crypto_functions=("keygen", "encapsulate", "decapsulate"),
                nist_quantum_security_level=nist_lvl,
                providers=(SW_LIBOQS, SW_PQ_LOGIC),
            ),
        )

    for raw_name, oid in MCELIECE_NAME_2_OID.items():
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name,
                primitive="kem",
                oid=str(oid),
                parameter_set_identifier=raw_name.replace("mceliece-", ""),
                crypto_functions=("keygen", "encapsulate", "decapsulate"),
                nist_quantum_security_level=1 if "348864" in raw_name else 3 if "460896" in raw_name else 5,
                providers=(SW_LIBOQS,),
            ),
        )

    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:sntrup761",
            name="sntrup761",
            primitive="kem",
            oid=str(id_sntrup761),
            parameter_set_identifier="761",
            crypto_functions=("keygen", "encapsulate", "decapsulate"),
            nist_quantum_security_level=3,
            providers=(SW_LIBOQS,),
        ),
    )
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:rsa-kem",
            name="RSA-KEM",
            primitive="kem",
            oid=str(rfc5990.id_kem_rsa),
            crypto_functions=("keygen", "encapsulate", "decapsulate"),
            classical_security_level=112,
            providers=(SW_CRYPTOGRAPHY, SW_PQ_LOGIC),
        ),
    )


def _resolve_composite_sig_deps(name: str, prehash: str) -> Tuple[str, ...]:
    """Return PQ, classical, and pre-hash component refs for a composite signature."""
    pq_ref = "alg:ml-dsa-44" if "ml-dsa-44" in name else "alg:ml-dsa-65" if "ml-dsa-65" in name else "alg:ml-dsa-87"
    if "rsa" in name:
        trad_ref = "alg:rsassa-pss-sha256" if "pss" in name else "alg:rsa-sha256"
    elif "ed25519" in name:
        trad_ref = "alg:ed25519"
    elif "ed448" in name:
        trad_ref = "alg:ed448"
    elif "secp256r1" in name:
        trad_ref = "alg:ecdsa-secp256r1"
    elif "secp384r1" in name:
        trad_ref = "alg:ecdsa-secp384r1"
    elif "secp521r1" in name:
        trad_ref = "alg:ecdsa-secp521r1"
    elif "brainpoolp256r1" in name.lower():
        trad_ref = "alg:ecdsa-brainpoolp256r1"
    elif "brainpoolp384r1" in name.lower():
        trad_ref = "alg:ecdsa-brainpoolp384r1"
    else:
        trad_ref = "alg:ec-public-key"
    hash_map = {
        "sha256": "alg:sha-256",
        "sha384": "alg:sha-384",
        "sha512": "alg:sha-512",
        "shake128": "alg:shake128",
        "shake256": "alg:shake256",
    }
    hash_ref = hash_map.get(prehash.lower(), normalize_alg_ref(prehash))
    return (pq_ref, trad_ref, hash_ref)


def _resolve_composite_kem_deps(name: str) -> Tuple[str, ...]:
    """Return PQ, classical, and combiner hash refs for a composite KEM or Chempat."""
    if "ml-kem-768" in name:
        pq_ref = "alg:ml-kem-768"
    elif "ml-kem-1024" in name:
        pq_ref = "alg:ml-kem-1024"
    elif "sntrup761" in name:
        pq_ref = "alg:sntrup761"
    elif "mceliece" in name:
        mceliece_key = next((k for k in MCELIECE_NAME_2_OID if k in name), "mceliece-348864")
        pq_ref = normalize_alg_ref(mceliece_key)
    elif "frodokem" in name:
        frodo_key = next((k for k in FRODOKEM_NAME_2_OID if k in name), "frodokem-976-aes")
        pq_ref = normalize_alg_ref(frodo_key)
    else:
        pq_ref = "alg:ml-kem-768"

    if "x25519" in name:
        trad_ref = "alg:x25519"
    elif "x448" in name:
        trad_ref = "alg:x448"
    elif "rsa" in name:
        trad_ref = "alg:rsaes-oaep"
    elif "secp256r1" in name:
        trad_ref = "alg:ecdh-secp256r1"
    elif "secp384r1" in name:
        trad_ref = "alg:ecdh-secp384r1"
    elif "secp521r1" in name:
        trad_ref = "alg:ecdh-secp521r1"
    elif "brainpoolp256r1" in name.lower():
        trad_ref = "alg:ecdh-brainpoolp256r1"
    elif "brainpoolp384r1" in name.lower():
        trad_ref = "alg:ecdh-brainpoolp384r1"
    elif "brainpoolp512r1" in name.lower():
        trad_ref = "alg:ecdh-brainpoolp512r1"
    else:
        trad_ref = "alg:ecdh-secp256r1"

    return (pq_ref, trad_ref, "alg:sha3-256")


def _populate_hybrid_combiners(catalog: Dict[str, AlgorithmSpec], oid_map: Dict[str, str]) -> None:
    """Populate X-Wing, Composite Signature, Composite KEM, and Chempat combiners."""
    _add_spec(
        catalog,
        oid_map,
        AlgorithmSpec(
            bom_ref="alg:xwing",
            name="X-Wing",
            primitive="combiner",
            oid=XWING_OID_STR,
            parameter_set_identifier="xwing-mlkem768-x25519",
            crypto_functions=("keygen", "encapsulate", "decapsulate"),
            classical_security_level=128,
            nist_quantum_security_level=3,
            depends_on=("alg:ml-kem-768", "alg:x25519", "alg:sha3-256"),
            properties=(("cmp:hybrid-scheme", "xwing-kem-combiner"),),
            providers=(SW_PQ_LOGIC, SW_CRYPTOGRAPHY, SW_LIBOQS),
        ),
    )

    for raw_name, oid in COMPOSITE_SIG_NAME_TO_OID.items():
        prehash = COMPOSITE_SIG_PREHASH_OID_2_HASH.get(oid, "sha256")
        deps = _resolve_composite_sig_deps(raw_name, prehash)
        nist_lvl = 2 if "44" in raw_name else 3 if "65" in raw_name else 5
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name,
                primitive="combiner",
                oid=str(oid),
                parameter_set_identifier=raw_name.replace("composite-sig-", ""),
                crypto_functions=("keygen", "sign", "verify"),
                classical_security_level=128 if nist_lvl <= 3 else 192,
                nist_quantum_security_level=nist_lvl,
                depends_on=deps,
                properties=(("cmp:hybrid-scheme", "composite-signature"),),
                providers=(SW_PQ_LOGIC, SW_CRYPTOGRAPHY, SW_LIBOQS),
            ),
        )

    for oid, raw_name in COMPOSITE_KEM_OID_2_NAME.items():
        deps = _resolve_composite_kem_deps(raw_name)
        nist_lvl = 3 if "768" in raw_name else 5
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name,
                primitive="combiner",
                oid=str(oid),
                parameter_set_identifier=raw_name.replace("composite-kem-", ""),
                crypto_functions=("keygen", "encapsulate", "decapsulate"),
                classical_security_level=128 if nist_lvl == 3 else 192,
                nist_quantum_security_level=nist_lvl,
                depends_on=deps,
                properties=(("cmp:hybrid-scheme", "composite-kem"),),
                providers=(SW_PQ_LOGIC, SW_CRYPTOGRAPHY, SW_LIBOQS),
            ),
        )

    for oid, raw_name in CHEMPAT_OID_2_NAME.items():
        deps = _resolve_composite_kem_deps(raw_name)
        _add_spec(
            catalog,
            oid_map,
            AlgorithmSpec(
                bom_ref=normalize_alg_ref(raw_name),
                name=raw_name,
                primitive="combiner",
                oid=str(oid),
                parameter_set_identifier=raw_name.replace("chempat-", ""),
                crypto_functions=("keygen", "encapsulate", "decapsulate"),
                classical_security_level=128,
                nist_quantum_security_level=3,
                depends_on=deps,
                properties=(("cmp:hybrid-scheme", "chempat-kem-combiner"),),
                providers=(SW_PQ_LOGIC, SW_CRYPTOGRAPHY, SW_LIBOQS),
            ),
        )


def build_algorithm_catalog() -> Tuple[Dict[str, AlgorithmSpec], Dict[str, str]]:
    """Build the full MockCA algorithm catalog and OID-to-bom-ref index."""
    catalog: Dict[str, AlgorithmSpec] = {}
    oid_map: Dict[str, str] = {}
    _populate_hashes_and_macs(catalog, oid_map)
    _populate_symmetric(catalog, oid_map)
    _populate_classical_asymmetric(catalog, oid_map)
    _populate_post_quantum(catalog, oid_map)
    _populate_hybrid_combiners(catalog, oid_map)
    return catalog, oid_map


ALGORITHM_CATALOG, OID_TO_ALG_REF = build_algorithm_catalog()


def resolve_oid_to_alg_ref(oid_str: str) -> Optional[str]:
    """Resolve an ASN.1 OID string to a canonical ``alg:*`` bom-ref if known."""
    return OID_TO_ALG_REF.get(oid_str)


def ensure_alg_spec_for_oid(oid_str: str, fallback_name: Optional[str] = None) -> AlgorithmSpec:
    """Return a known ``AlgorithmSpec`` for *oid_str* or synthesize a valid fallback."""
    existing_ref = resolve_oid_to_alg_ref(oid_str)
    if existing_ref is not None and existing_ref in ALGORITHM_CATALOG:
        return ALGORITHM_CATALOG[existing_ref]

    display = fallback_name or f"OID-{oid_str}"
    slug = oid_str.replace(".", "-")
    return AlgorithmSpec(
        bom_ref=f"alg:oid-{slug}",
        name=display,
        primitive="other",
        oid=oid_str,
        properties=(("cmp:catalog-fallback", "true"),),
    )


def get_protocol_catalog() -> List[ProtocolSpec]:
    """Return the protocol assets exposed by MockCA."""
    return [
        ProtocolSpec(
            bom_ref="proto:cmp-v2-v3:issuing",
            name="CMP / LwCMP (RFC 9810 / RFC 9483)",
            version="CMPv2/CMPv3",
            endpoints=(
                "/issuing",
                "/{ir,cr,p10cr,kur,ccr,rr,certConf,genm,nested,popdecr}",
                "/issuing/{ir,cr,p10cr,kur,ccr,rr,certConf,genm,nested,popdecr}",
                "/.well-known/cmp/p/{ir,cr,p10cr,kur,ccr,rr,certConf,genm,nested,popdecr}",
            ),
            transport="HTTP/1.1 + ASN.1 DER (application/pkixcmp)",
            crypto_refs=(
                "alg:ed25519",
                "alg:password-based-mac",
                "alg:pbmac1",
                "alg:kem-based-mac",
                "alg:dh-based-mac",
                "alg:hmac-sha256",
                "alg:xwing",
                "alg:ml-kem-768",
                "alg:rsa",
                "alg:ecdsa-sha256",
            ),
            properties=(("cmp:rfc", "RFC 9810, RFC 9483, RFC 9481"),),
        ),
        ProtocolSpec(
            bom_ref="proto:cmp-hybrid:chameleon",
            name="CMP Hybrid Chameleon",
            version="draft-ietf-lamps-chameleon",
            endpoints=("/chameleon",),
            transport="HTTP/1.1 + ASN.1 DER (application/pkixcmp)",
            crypto_refs=("alg:ed25519", "alg:ml-dsa-44", "alg:ecdsa-sha256"),
            properties=(("cmp:hybrid-scheme", "chameleon-delta-certificate"),),
        ),
        ProtocolSpec(
            bom_ref="proto:cmp-hybrid:catalyst",
            name="CMP Hybrid Catalyst",
            version="ITU-T X.509 / 9.8",
            endpoints=("/catalyst-sig", "/catalyst-issuing"),
            transport="HTTP/1.1 + ASN.1 DER (application/pkixcmp)",
            crypto_refs=("alg:ed25519", "alg:ml-dsa-44", "alg:ecdsa-sha256"),
            properties=(("cmp:hybrid-scheme", "catalyst-alt-extensions"),),
        ),
        ProtocolSpec(
            bom_ref="proto:cmp-hybrid:multi-auth",
            name="CMP Multi-Auth Binding",
            version="RFC 9783 / Multi-Auth",
            endpoints=("/multi-auth",),
            transport="HTTP/1.1 + ASN.1 DER (application/pkixcmp)",
            crypto_refs=("alg:ed25519", "alg:ml-dsa-44", "alg:ecdsa-sha256"),
            properties=(("cmp:hybrid-scheme", "multi-auth-binding"),),
        ),
        ProtocolSpec(
            bom_ref="proto:cmp-hybrid:related-cert",
            name="CMP Related Certificates",
            version="RFC 9783",
            endpoints=("/related-cert",),
            transport="HTTP/1.1 + ASN.1 DER (application/pkixcmp)",
            crypto_refs=("alg:ed25519", "alg:ml-dsa-44", "alg:sha-256"),
            properties=(("cmp:rfc", "RFC 9783"),),
        ),
        ProtocolSpec(
            bom_ref="proto:cmp-hybrid:cert-discovery",
            name="CMP Hybrid Certificate Discovery",
            version="draft-lamps-cert-discovery",
            endpoints=("/cert-discovery",),
            transport="HTTP/1.1 + ASN.1 DER (application/pkixcmp)",
            crypto_refs=("alg:ed25519", "alg:ml-dsa-44"),
            properties=(("cmp:hybrid-scheme", "cert-discovery"),),
        ),
        ProtocolSpec(
            bom_ref="proto:ocsp:v1",
            name="OCSP (RFC 6960)",
            version="1.0",
            endpoints=("/ocsp",),
            transport="HTTP/1.1 + ASN.1 DER (application/ocsp-response)",
            crypto_refs=("alg:ed25519", "alg:sha-256", "alg:sha-1"),
            properties=(("cmp:rfc", "RFC 6960"),),
        ),
        ProtocolSpec(
            bom_ref="proto:crl-http:v2",
            name="CRL & CA Certificate Distribution",
            version="X.509 CRL v2",
            endpoints=("/crl", "/root-cert", "/cert/<serial_number>"),
            transport="HTTP/1.1 + DER/Base64 (application/pkix-crl, application/pkix-cert)",
            crypto_refs=("alg:ed25519", "alg:sha-256"),
            properties=(("cmp:rfc", "RFC 5280"),),
        ),
    ]
