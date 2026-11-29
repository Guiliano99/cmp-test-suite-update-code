# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""PQC- and hybrid-aware X.509 certificate and key metadata scanner for MockCA."""

import hashlib
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional, Tuple

from pyasn1.codec.der import decoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc5280, rfc5480, rfc9480

from mock_ca.cbom.catalog import AlgorithmSpec, ensure_alg_spec_for_oid, resolve_oid_to_alg_ref
from resources.asn1utils import encode_to_der
from resources.certutils import load_public_key_from_cert
from resources.oid_mapping import may_return_oid_to_name
from resources.utils import get_openssl_name_notation, load_certificate_chain


@dataclass(frozen=True)
class ScannedCertificate:
    """Extracted metadata for an X.509 certificate component.

    Attributes:
        bom_ref: Canonical certificate bom-ref.
        name: Human-readable certificate display name.
        subject_name: Subject distinguished name string.
        issuer_name: Issuer distinguished name string.
        serial_number: Uppercase hexadecimal serial number.
        not_valid_before: UTC validity start timestamp.
        not_valid_after: UTC validity end timestamp.
        sha256_fingerprint: Lowercase hex SHA-256 digest of DER-encoded certificate.
        signature_algorithm_oid: Dotted OID string of the certificate signatureAlgorithm.
        signature_algorithm_ref: Canonical ``alg:*`` bom-ref for the signature algorithm.
        public_key_ref: Canonical ``key:pub:*`` bom-ref for the embedded public key.
        certificate_state: CycloneDX 1.7 certificateState enum value.
        source_path: Optional repository-relative source path.

    """

    bom_ref: str
    name: str
    subject_name: str
    issuer_name: str
    serial_number: str
    not_valid_before: Optional[datetime]
    not_valid_after: Optional[datetime]
    sha256_fingerprint: str
    signature_algorithm_oid: str
    signature_algorithm_ref: str
    public_key_ref: str
    certificate_state: str
    source_path: Optional[str] = None


@dataclass(frozen=True)
class ScannedKeyMaterial:
    """Extracted metadata for public/private keys or shared secrets (never secret values).

    Attributes:
        bom_ref: Canonical key/secret bom-ref.
        name: Display name for the material component.
        material_type: CycloneDX ``RelatedCryptoMaterialType`` value.
        material_id: Stable identifier string for ``relatedCryptoMaterialProperties.id``.
        state: CycloneDX ``RelatedCryptoMaterialState`` value.
        algorithm_oid: Dotted OID string of the associated algorithm.
        algorithm_ref: Canonical ``alg:*`` bom-ref of the associated algorithm.
        size_bits: Key or secret size in bits, if known.
        material_format: Encoding format (e.g., ``SPKI``, ``PEM``, ``raw``).
        source_path: Optional source file path.

    """

    bom_ref: str
    name: str
    material_type: str
    material_id: str
    state: str
    algorithm_oid: Optional[str]
    algorithm_ref: str
    size_bits: Optional[int] = None
    material_format: Optional[str] = None
    source_path: Optional[str] = None


def _slugify(value: str) -> str:
    """Convert an arbitrary label into a safe CycloneDX bom-ref segment."""
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip().lower()).strip("-")
    return cleaned or "asset"


def _parse_asn1_time(asn1_time: rfc5280.Time) -> Optional[datetime]:
    """Parse a pyasn1 ``Time`` CHOICE (``utcTime`` or ``generalTime``) into UTC datetime."""
    if not asn1_time.isValue:
        return None
    choice = asn1_time.getName()
    raw = str(asn1_time[choice])
    try:
        if choice == "utcTime":
            dt = datetime.strptime(raw.rstrip("Z"), "%y%m%d%H%M%S")
            year = dt.year if dt.year < 2050 else dt.year - 100
            return dt.replace(year=year, tzinfo=timezone.utc)
        if choice == "generalTime":
            cleaned = raw.rstrip("Z").split(".", maxsplit=1)[0]
            return datetime.strptime(cleaned, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return None


def _format_name(name: rfc9480.Name) -> str:
    """Format a pyasn1 X.509 Name into a readable DN string."""
    formatted = get_openssl_name_notation(name)
    if formatted:
        return formatted
    parts: List[str] = []
    for rdn in name["rdnSequence"]:
        for attr in rdn:
            oid_str = str(attr["type"])
            try:
                val = str(decoder.decode(attr["value"])[0].prettyPrint())
            except Exception:  # pylint: disable=broad-except
                val = attr["value"].asOctets().hex()
            parts.append(f"{oid_str}={val}")
    return ",".join(parts) or "Unknown"


def _extract_spki_alg_oid_and_size(cert: rfc9480.CMPCertificate) -> Tuple[str, Optional[int]]:
    """Extract the effective public-key algorithm OID and bit size from SPKI."""
    spki = cert["tbsCertificate"]["subjectPublicKeyInfo"]
    alg_oid = str(spki["algorithm"]["algorithm"])

    if alg_oid == "1.2.840.10045.2.1" and spki["algorithm"]["parameters"].isValue:
        try:
            ec_params, _ = decoder.decode(spki["algorithm"]["parameters"], asn1Spec=rfc5480.ECParameters())
            if ec_params.getName() == "namedCurve":
                alg_oid = str(ec_params["namedCurve"])
        except Exception:  # pylint: disable=broad-except
            try:
                named_oid, _ = decoder.decode(spki["algorithm"]["parameters"], asn1Spec=univ.ObjectIdentifier())
                alg_oid = str(named_oid)
            except Exception:  # pylint: disable=broad-except
                pass

    size_bits: Optional[int] = None
    try:
        pub_key = load_public_key_from_cert(cert)
        key_size = getattr(pub_key, "key_size", None)
        if isinstance(key_size, int) and key_size > 0:
            size_bits = key_size
    except Exception:  # pylint: disable=broad-except
        pass

    if size_bits is None and spki["subjectPublicKey"].isValue:
        size_bits = len(spki["subjectPublicKey"])

    return alg_oid, size_bits


def _compute_certificate_state(
    not_before: Optional[datetime],
    not_after: Optional[datetime],
    is_revoked: bool,
    reference_time: Optional[datetime] = None,
) -> str:
    """Determine CycloneDX 1.7 NIST SP 800-57 certificateState."""
    if is_revoked:
        return "revoked"
    now = reference_time or datetime.now(timezone.utc)
    if not_before is not None and now < not_before:
        return "pre-activation"
    if not_after is not None and now > not_after:
        return "deactivated"
    return "active"


def _resolve_alg_spec(oid_str: str) -> AlgorithmSpec:
    """Resolve an OID to a catalog ``AlgorithmSpec`` or safe fallback."""
    existing = resolve_oid_to_alg_ref(oid_str)
    if existing is not None:
        return ensure_alg_spec_for_oid(oid_str)
    try:
        friendly = may_return_oid_to_name(univ.ObjectIdentifier(oid_str))
    except Exception:  # pylint: disable=broad-except
        friendly = None
    return ensure_alg_spec_for_oid(oid_str, fallback_name=friendly)


def scan_cmp_certificate(
    cert: rfc9480.CMPCertificate,
    role: str,
    source_path: Optional[str] = None,
    is_revoked: bool = False,
    reference_time: Optional[datetime] = None,
) -> Tuple[ScannedCertificate, ScannedKeyMaterial, List[AlgorithmSpec]]:
    """Extract CycloneDX CBOM metadata from a ``CMPCertificate``."""
    der_bytes = encode_to_der(cert)
    fp_sha256 = hashlib.sha256(der_bytes).hexdigest()
    short_fp = fp_sha256[:12]
    slug = _slugify(role)

    tbs = cert["tbsCertificate"]
    subject_name = _format_name(tbs["subject"])
    issuer_name = _format_name(tbs["issuer"])
    serial_hex = format(int(tbs["serialNumber"]), "X")
    not_before = _parse_asn1_time(tbs["validity"]["notBefore"])
    not_after = _parse_asn1_time(tbs["validity"]["notAfter"])
    cert_state = _compute_certificate_state(
        not_before=not_before,
        not_after=not_after,
        is_revoked=is_revoked,
        reference_time=reference_time,
    )

    sig_oid = str(cert["signatureAlgorithm"]["algorithm"])
    sig_spec = _resolve_alg_spec(sig_oid)

    spki_oid, key_size_bits = _extract_spki_alg_oid_and_size(cert)
    spki_spec = _resolve_alg_spec(spki_oid)

    cert_ref = f"cert:{slug}:{short_fp}"
    pub_key_ref = f"key:pub:{slug}:{short_fp}"

    scanned_cert = ScannedCertificate(
        bom_ref=cert_ref,
        name=f"{role} ({subject_name})",
        subject_name=subject_name,
        issuer_name=issuer_name,
        serial_number=serial_hex,
        not_valid_before=not_before,
        not_valid_after=not_after,
        sha256_fingerprint=fp_sha256,
        signature_algorithm_oid=sig_oid,
        signature_algorithm_ref=sig_spec.bom_ref,
        public_key_ref=pub_key_ref,
        certificate_state=cert_state,
        source_path=source_path,
    )
    pub_key_material = ScannedKeyMaterial(
        bom_ref=pub_key_ref,
        name=f"{role} Public Key ({spki_spec.name})",
        material_type="public-key",
        material_id=f"{slug}-pub-{short_fp}",
        state="compromised" if is_revoked else "active" if cert_state == "active" else "deactivated",
        algorithm_oid=spki_oid,
        algorithm_ref=spki_spec.bom_ref,
        size_bits=key_size_bits,
        material_format="SPKI",
        source_path=source_path,
    )
    return scanned_cert, pub_key_material, [sig_spec, spki_spec]


def scan_pem_directory(
    directory: str,
    role_prefix: str = "fixture",
) -> List[Tuple[ScannedCertificate, ScannedKeyMaterial, List[AlgorithmSpec]]]:
    """Scan all X.509 PEM certificates under *directory* without dropping PQC OIDs."""
    results: List[Tuple[ScannedCertificate, ScannedKeyMaterial, List[AlgorithmSpec]]] = []
    root = Path(directory)
    if not root.exists():
        return results

    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".pem", ".crt", ".cer"}:
            continue
        try:
            text = path.read_text(encoding="ascii", errors="ignore")
        except OSError:
            continue
        if "-----BEGIN CERTIFICATE-----" not in text:
            continue
        try:
            certs = load_certificate_chain(str(path))
        except Exception:  # pylint: disable=broad-except
            continue
        rel_path = os.path.relpath(path, start=".") if path.exists() else str(path)
        for idx, cert in enumerate(certs):
            role = f"{role_prefix}-{path.stem}" if len(certs) == 1 else f"{role_prefix}-{path.stem}-{idx}"
            results.append(scan_cmp_certificate(cert=cert, role=role, source_path=rel_path))
    return results


def scan_private_key_metadata(
    key: Any,
    role: str,
    source_path: Optional[str] = None,
) -> Tuple[ScannedKeyMaterial, AlgorithmSpec]:
    """Extract non-sensitive metadata for an in-memory private key (never key bytes)."""
    oid_str: Optional[str] = None
    fallback_name: Optional[str] = None

    get_oid = getattr(key, "get_oid", None)
    if callable(get_oid):
        try:
            oid_str = str(get_oid())
        except Exception:  # pylint: disable=broad-except
            oid_str = None

    key_name = getattr(key, "name", None)
    if isinstance(key_name, str) and key_name:
        fallback_name = key_name

    if oid_str is None:
        cls_name = type(key).__name__.lower()
        if "ed25519" in cls_name:
            oid_str = "1.3.101.112"
        elif "ed448" in cls_name:
            oid_str = "1.3.101.113"
        elif "x25519" in cls_name:
            oid_str = "1.3.101.110"
        elif "x448" in cls_name:
            oid_str = "1.3.101.111"
        elif "rsa" in cls_name:
            oid_str = "1.2.840.113549.1.1.1"
        elif "ellipticcurve" in cls_name or "ec" in cls_name:
            curve = getattr(key, "curve", None)
            curve_name = getattr(curve, "name", "") if curve is not None else ""
            if curve_name == "secp384r1":
                oid_str = "1.3.132.0.34"
            elif curve_name == "secp521r1":
                oid_str = "1.3.132.0.35"
            else:
                oid_str = "1.2.840.10045.3.1.7"
        else:
            oid_str = "1.2.840.113549.1.1.1"

    alg_spec = _resolve_alg_spec(oid_str) if oid_str else ensure_alg_spec_for_oid("0.0", fallback_name)
    raw_size = getattr(key, "key_size", None)
    size_bits = int(raw_size) if isinstance(raw_size, int) and raw_size > 0 else None
    slug = _slugify(role)

    material = ScannedKeyMaterial(
        bom_ref=f"key:priv:{slug}",
        name=f"{role} Private Key ({alg_spec.name})",
        material_type="private-key",
        material_id=f"{slug}-priv",
        state="active",
        algorithm_oid=alg_spec.oid,
        algorithm_ref=alg_spec.bom_ref,
        size_bits=size_bits,
        material_format="PEM" if source_path else "in-memory",
        source_path=source_path,
    )
    return material, alg_spec


def build_preshared_secret_metadata(secret_id: str = "cmp-preshared-mac") -> ScannedKeyMaterial:
    """Return metadata-only representation for the MockCA CMP pre-shared secret."""
    return ScannedKeyMaterial(
        bom_ref=f"secret:{_slugify(secret_id)}",
        name="MockCA CMP Pre-Shared Secret (Metadata Only)",
        material_type="password",
        material_id=secret_id,
        state="active",
        algorithm_oid="1.2.840.113533.7.66.13",
        algorithm_ref="alg:password-based-mac",
        material_format="opaque-secret",
    )
