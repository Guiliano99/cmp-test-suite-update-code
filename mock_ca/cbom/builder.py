# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0
# pyright: reportCallIssue=false
# Note: cyclonedx-python-lib uses py_serializable.@serializable_class without ParamSpec,
# which causes pyright to misreport constructor kwargs on CycloneDX model classes.

"""CycloneDX 1.7 CBOM builder, external BOM merger, and strict schema validator."""

import copy
import importlib.metadata
import json
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Sequence, Set, Tuple
from uuid import uuid4

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CertificateProperties,
    CryptoAssetType,
    CryptoExecutionEnvironment,
    CryptoFunction,
    CryptoMode,
    CryptoPadding,
    CryptoPrimitive,
    CryptoProperties,
    ProtocolProperties,
    ProtocolPropertiesType,
    RelatedCryptoMaterialProperties,
    RelatedCryptoMaterialState,
    RelatedCryptoMaterialType,
)
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.tool import ToolRepository
from cyclonedx.output.json import JsonV1Dot7
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL

from mock_ca.cbom.artifact_scanner import (
    ScannedCertificate,
    ScannedKeyMaterial,
    build_preshared_secret_metadata,
    scan_cmp_certificate,
    scan_pem_directory,
    scan_private_key_metadata,
)
from mock_ca.cbom.catalog import (
    ALGORITHM_CATALOG,
    AlgorithmSpec,
    ProtocolSpec,
    SoftwareSpec,
    ensure_alg_spec_for_oid,
    get_protocol_catalog,
    get_software_catalog,
    resolve_oid_to_alg_ref,
)
from mock_ca.cbom.runtime_tracker import RuntimeCryptoTracker

APP_BOM_REF = "app:siemens-cmp-mock-ca"
CDX_17_SCHEMA_URI = "http://cyclonedx.org/schema/bom-1.7.schema.json"


@dataclass(frozen=True)
class CBOMBuildOptions:
    """Configuration options controlling MockCA CBOM generation.

    Attributes:
        mode: ``"active"`` includes only operational/runtime crypto assets; ``"full"`` adds
            all supported classical, post-quantum, and hybrid catalog algorithms.
        scan_dirs: Filesystem directories scanned for X.509 certificate fixtures.
        include_operational_handler_assets: Whether to introspect certificates/keys on ``handler``.
        validate: Whether to validate the output strictly against CycloneDX 1.7 JSON schema.
        deterministic_timestamp: Optional fixed timestamp for reproducible BOM generation.

    """

    mode: Literal["active", "full"] = "full"
    scan_dirs: Tuple[str, ...] = ("data/mock_ca", "data/trusted_ras")
    include_operational_handler_assets: bool = True
    validate: bool = True
    deterministic_timestamp: Optional[datetime] = None


def _read_suite_version() -> str:
    """Read the repository VERSION file, falling back to ``0.0.2``."""
    version_path = Path("VERSION")
    if version_path.is_file():
        text = version_path.read_text(encoding="utf-8").strip()
        if text:
            return text
    return "0.0.2"


def _resolve_software_version(spec: SoftwareSpec) -> Optional[str]:
    """Resolve the installed version for a software dependency."""
    if spec.package_name:
        try:
            return importlib.metadata.version(spec.package_name)
        except importlib.metadata.PackageNotFoundError:
            return None
    if spec.bom_ref == "pkg:generic/openssl":
        try:
            proc = subprocess.run(
                ["openssl", "version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            parts = proc.stdout.strip().split()
            if len(parts) >= 2:
                return parts[1]
        except OSError:
            return None
    if spec.bom_ref == "pkg:generic/cmp-test-suite-pq-logic":
        return _read_suite_version()
    return None


def _build_algorithm_component(spec: AlgorithmSpec, is_active: bool, contexts: Sequence[str]) -> Component:
    """Construct a CycloneDX cryptographic-asset Component for an ``AlgorithmSpec``."""
    primitive = CryptoPrimitive(spec.primitive)
    mode = CryptoMode(spec.mode) if spec.mode else None
    padding = CryptoPadding(spec.padding) if spec.padding else None
    crypto_functions = [CryptoFunction(func) for func in spec.crypto_functions] or None

    alg_props = AlgorithmProperties(
        primitive=primitive,
        parameter_set_identifier=spec.parameter_set_identifier,
        curve=spec.curve,
        execution_environment=CryptoExecutionEnvironment.SOFTWARE_PLAIN_RAM,
        mode=mode,
        padding=padding,
        crypto_functions=crypto_functions,
        classical_security_level=spec.classical_security_level,
        nist_quantum_security_level=spec.nist_quantum_security_level,
    )
    props = [Property(name="cmp:usage", value="active" if is_active else "supported")]
    if contexts:
        props.append(Property(name="cmp:runtime-contexts", value=",".join(sorted(set(contexts)))))
    for prop_name, prop_val in spec.properties:
        props.append(Property(name=prop_name, value=prop_val))

    return Component(
        name=spec.name,
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        bom_ref=BomRef(spec.bom_ref),
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.ALGORITHM,
            algorithm_properties=alg_props,
            oid=spec.oid,
        ),
        properties=props,
    )


def _build_certificate_component(cert: ScannedCertificate) -> Component:
    """Construct a CycloneDX cryptographic-asset Component for a scanned certificate."""
    props: List[Property] = []
    if cert.source_path:
        props.append(Property(name="cmp:source-path", value=cert.source_path))

    return Component(
        name=cert.name,
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        bom_ref=BomRef(cert.bom_ref),
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.CERTIFICATE,
            certificate_properties=CertificateProperties(
                subject_name=cert.subject_name,
                issuer_name=cert.issuer_name,
                not_valid_before=cert.not_valid_before,
                not_valid_after=cert.not_valid_after,
                signature_algorithm_ref=BomRef(cert.signature_algorithm_ref),
                subject_public_key_ref=BomRef(cert.public_key_ref),
                certificate_format="X.509",
                certificate_extension="pem" if cert.source_path and cert.source_path.endswith(".pem") else "der",
            ),
        ),
        properties=props or None,
    )


def _build_key_material_component(mat: ScannedKeyMaterial) -> Component:
    """Construct a metadata-only ``related-crypto-material`` Component (never secret values)."""
    props: List[Property] = []
    if mat.source_path:
        props.append(Property(name="cmp:source-path", value=mat.source_path))

    return Component(
        name=mat.name,
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        bom_ref=BomRef(mat.bom_ref),
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
            oid=mat.algorithm_oid,
            related_crypto_material_properties=RelatedCryptoMaterialProperties(
                type=RelatedCryptoMaterialType(mat.material_type),
                id=mat.material_id,
                state=RelatedCryptoMaterialState(mat.state),
                algorithm_ref=BomRef(mat.algorithm_ref),
                size=mat.size_bits,
                format=mat.material_format,
                value=None,
            ),
        ),
        properties=props or None,
    )


def _build_protocol_component(
    proto: ProtocolSpec,
    included_alg_refs: Set[str],
    is_active: bool,
) -> Component:
    """Construct a CycloneDX protocol Component."""
    active_crypto_refs = [BomRef(ref) for ref in proto.crypto_refs if ref in included_alg_refs]
    props = [
        Property(name="cmp:endpoints", value=", ".join(proto.endpoints)),
        Property(name="cmp:transport", value=proto.transport),
        Property(name="cmp:usage", value="active" if is_active else "supported"),
    ]
    for prop_name, prop_val in proto.properties:
        props.append(Property(name=prop_name, value=prop_val))

    return Component(
        name=proto.name,
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        bom_ref=BomRef(proto.bom_ref),
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(
                type=ProtocolPropertiesType.OTHER,
                version=proto.version,
                crypto_refs=active_crypto_refs or None,
            ),
        ),
        properties=props,
    )


class MockCACBOMBuilder:
    """Builds a CycloneDX 1.7 CBOM for MockCA from operational state, files, and catalog."""

    def __init__(
        self,
        handler: Optional[Any] = None,
        tracker: Optional[RuntimeCryptoTracker] = None,
        options: Optional[CBOMBuildOptions] = None,
    ) -> None:
        """Initialize the CBOM builder with optional live ``CAHandler`` and tracker."""
        self.handler = handler
        self.tracker = tracker or getattr(handler, "cbom_tracker", None) or RuntimeCryptoTracker()
        self.options = options or CBOMBuildOptions()

    def _collect_handler_assets(
        self,
    ) -> Tuple[List[ScannedCertificate], List[ScannedKeyMaterial], List[AlgorithmSpec], Set[str]]:
        """Extract certificates, key metadata, and active algorithms from ``CAHandler``."""
        certs: List[ScannedCertificate] = []
        materials: List[ScannedKeyMaterial] = []
        specs: List[AlgorithmSpec] = []
        active_refs: Set[str] = set()
        seen_fps: Set[str] = set()

        if self.handler is None or not self.options.include_operational_handler_assets:
            return certs, materials, specs, active_refs

        def _add_cert(cert_obj: Any, role: str, is_revoked: bool = False) -> None:
            if cert_obj is None:
                return
            scanned_cert, pub_mat, cert_specs = scan_cmp_certificate(
                cert=cert_obj,
                role=role,
                is_revoked=is_revoked,
            )
            if scanned_cert.sha256_fingerprint in seen_fps:
                return
            seen_fps.add(scanned_cert.sha256_fingerprint)
            certs.append(scanned_cert)
            materials.append(pub_mat)
            specs.extend(cert_specs)
            active_refs.add(scanned_cert.signature_algorithm_ref)
            active_refs.add(pub_mat.algorithm_ref)

        def _add_priv_key(key_obj: Any, role: str) -> None:
            if key_obj is None:
                return
            key_mat, key_spec = scan_private_key_metadata(key=key_obj, role=role)
            materials.append(key_mat)
            specs.append(key_spec)
            active_refs.add(key_spec.bom_ref)

        _add_cert(getattr(self.handler, "ca_cert", None), "mockca-root-ca")
        _add_priv_key(getattr(self.handler, "ca_key", None), "mockca-root-ca")

        _add_cert(getattr(self.handler, "comp_cert", None), "mockca-composite-ca")
        _add_priv_key(getattr(self.handler, "comp_key", None), "mockca-composite-ca")

        _add_cert(getattr(self.handler, "kga_cert", None), "mockca-kga")
        _add_priv_key(getattr(self.handler, "kga_key", None), "mockca-kga")

        _add_cert(getattr(self.handler, "xwing_cert", None), "mockca-xwing-kem")
        _add_priv_key(getattr(self.handler, "xwing_key", None), "mockca-xwing-kem")

        _add_cert(getattr(self.handler, "hybrid_cert", None), "mockca-hybrid-kem")
        _add_priv_key(getattr(self.handler, "hybrid_kem", None), "mockca-hybrid-kem")

        op_state = getattr(self.handler, "operation_state", None)
        if op_state is not None:
            for attr_cert, attr_key, role in [
                ("ecc_cert", "ecc_key", "mockca-kari-ecc"),
                ("x25519_cert", "x25519_key", "mockca-kari-x25519"),
                ("x448_cert", "x448_key", "mockca-kari-x448"),
                ("encr_rsa_cert", "encr_rsa_key", "mockca-encr-rsa"),
                ("kem_cert", "kem_key", "mockca-kem-ml-kem"),
                ("hybrid_kem_cert", "hybrid_kem_key", "mockca-hybrid-kem-op"),
            ]:
                _add_cert(getattr(op_state, attr_cert, None), role)
                _add_priv_key(getattr(op_state, attr_key, None), role)

        state_obj = getattr(self.handler, "state", None)
        rev_handler = getattr(self.handler, "rev_handler", None)
        issued_certs = getattr(state_obj, "issued_certs", None)
        if isinstance(issued_certs, list):
            for idx, issued_cert in enumerate(issued_certs):
                revoked = False
                if rev_handler is not None and callable(getattr(rev_handler, "is_revoked", None)):
                    try:
                        revoked = bool(rev_handler.is_revoked(issued_cert))
                    except Exception:  # pylint: disable=broad-except
                        revoked = False
                _add_cert(issued_cert, f"issued-{idx}", is_revoked=revoked)

        if getattr(self.handler, "pre_shared_secret", None) is not None:
            secret_mat = build_preshared_secret_metadata()
            materials.append(secret_mat)
            active_refs.add(secret_mat.algorithm_ref)

        return certs, materials, specs, active_refs

    def build_dict(self) -> Dict[str, Any]:
        """Build and return the CycloneDX 1.7 CBOM as a Python dictionary."""
        snapshot = self.tracker.snapshot()
        certs, materials, discovered_specs, active_alg_refs = self._collect_handler_assets()
        seen_fps = {cert.sha256_fingerprint for cert in certs}

        for scan_dir in self.options.scan_dirs:
            for scanned_cert, pub_mat, cert_specs in scan_pem_directory(scan_dir, role_prefix="fixture"):
                if scanned_cert.sha256_fingerprint in seen_fps:
                    continue
                seen_fps.add(scanned_cert.sha256_fingerprint)
                certs.append(scanned_cert)
                materials.append(pub_mat)
                discovered_specs.extend(cert_specs)
                active_alg_refs.add(scanned_cert.signature_algorithm_ref)
                active_alg_refs.add(pub_mat.algorithm_ref)

        runtime_contexts: Dict[str, List[str]] = {}
        for oid_str in snapshot.algorithm_oids:
            spec = ensure_alg_spec_for_oid(oid_str)
            discovered_specs.append(spec)
            active_alg_refs.add(spec.bom_ref)
            runtime_contexts.setdefault(spec.bom_ref, []).extend(snapshot.contexts_by_ref.get(oid_str, []))

        for alg_ref in snapshot.algorithm_refs:
            if alg_ref in ALGORITHM_CATALOG:
                discovered_specs.append(ALGORITHM_CATALOG[alg_ref])
            active_alg_refs.add(alg_ref)
            runtime_contexts.setdefault(alg_ref, []).extend(snapshot.contexts_by_ref.get(alg_ref, []))

        included_algs: Dict[str, AlgorithmSpec] = {}
        for spec in discovered_specs:
            included_algs[spec.bom_ref] = spec

        if self.options.mode == "full":
            included_algs.update(ALGORITHM_CATALOG)

        # Ensure transitive combiner dependencies are always present in the BOM.
        queue = list(included_algs.values())
        while queue:
            current = queue.pop(0)
            for dep_ref in current.depends_on:
                if dep_ref not in included_algs and dep_ref in ALGORITHM_CATALOG:
                    dep_spec = ALGORITHM_CATALOG[dep_ref]
                    included_algs[dep_ref] = dep_spec
                    queue.append(dep_spec)
                if current.bom_ref in active_alg_refs:
                    active_alg_refs.add(dep_ref)

        software_catalog = get_software_catalog()
        software_components: List[Component] = []
        for sw_spec in software_catalog.values():
            version = _resolve_software_version(sw_spec)
            purl = PackageURL(type=sw_spec.purl_type, name=sw_spec.name, version=version)
            software_components.append(
                Component(
                    name=sw_spec.name,
                    type=ComponentType.LIBRARY,
                    bom_ref=BomRef(sw_spec.bom_ref),
                    version=version,
                    description=sw_spec.description,
                    purl=purl,
                )
            )

        protocols = get_protocol_catalog()
        protocol_components: List[Component] = []
        for proto in protocols:
            proto_active = any(
                ep.split("{", maxsplit=1)[0].rstrip("/") in path
                for ep in proto.endpoints
                for path in snapshot.endpoints
            )
            is_default_cmp_proto = self.handler is not None and proto.bom_ref == "proto:cmp-v2-v3:issuing"
            protocol_components.append(
                _build_protocol_component(
                    proto=proto,
                    included_alg_refs=set(included_algs.keys()),
                    is_active=proto_active or is_default_cmp_proto,
                )
            )

        alg_components = [
            _build_algorithm_component(
                spec=spec,
                is_active=spec.bom_ref in active_alg_refs,
                contexts=runtime_contexts.get(spec.bom_ref, []),
            )
            for spec in sorted(included_algs.values(), key=lambda item: item.bom_ref)
        ]

        cert_components = [_build_certificate_component(cert) for cert in certs]
        mat_components = [_build_key_material_component(mat) for mat in materials]

        all_components = (
            software_components + protocol_components + alg_components + cert_components + mat_components
        )
        valid_component_refs = (
            set(software_catalog.keys())
            | {proto.bom_ref for proto in protocols}
            | set(included_algs.keys())
            | {cert.bom_ref for cert in certs}
            | {mat.bom_ref for mat in materials}
        )

        dep_edges: Dict[str, Set[str]] = {APP_BOM_REF: set()}
        for ref in valid_component_refs:
            dep_edges[ref] = set()

        for sw_ref in software_catalog:
            if sw_ref in valid_component_refs:
                dep_edges[APP_BOM_REF].add(sw_ref)

        for proto in protocols:
            if proto.bom_ref in valid_component_refs:
                dep_edges[APP_BOM_REF].add(proto.bom_ref)
                for alg_ref in proto.crypto_refs:
                    if alg_ref in valid_component_refs:
                        dep_edges[proto.bom_ref].add(alg_ref)

        for cert in certs:
            dep_edges[APP_BOM_REF].add(cert.bom_ref)
            if cert.signature_algorithm_ref in valid_component_refs:
                dep_edges[cert.bom_ref].add(cert.signature_algorithm_ref)
            if cert.public_key_ref in valid_component_refs:
                dep_edges[cert.bom_ref].add(cert.public_key_ref)

        for mat in materials:
            if mat.material_type in {"password", "private-key"}:
                dep_edges[APP_BOM_REF].add(mat.bom_ref)
            if mat.algorithm_ref in valid_component_refs:
                dep_edges[mat.bom_ref].add(mat.algorithm_ref)

        for spec in included_algs.values():
            for dep_ref in spec.depends_on:
                if dep_ref in valid_component_refs:
                    dep_edges[spec.bom_ref].add(dep_ref)
            for provider_ref in spec.providers:
                if provider_ref in valid_component_refs:
                    dep_edges[provider_ref].add(spec.bom_ref)

        dependencies = [
            Dependency(
                ref=BomRef(src_ref),
                dependencies=[Dependency(ref=BomRef(target_ref)) for target_ref in sorted(targets)],
            )
            for src_ref, targets in sorted(dep_edges.items())
            if targets
        ]

        suite_version = _read_suite_version()
        root_app = Component(
            name="cmp-test-suite-mock-ca",
            type=ComponentType.APPLICATION,
            bom_ref=BomRef(APP_BOM_REF),
            version=suite_version,
            description="Siemens CMP Protocol Compliance Test Suite MockCA service.",
        )

        timestamp = self.options.deterministic_timestamp or datetime.now(timezone.utc)
        bom = Bom(
            serial_number=uuid4(),
            version=1,
            metadata=BomMetaData(
                timestamp=timestamp,
                tools=ToolRepository(
                    components=[
                        Component(
                            name="mock-ca-cbom-builder",
                            type=ComponentType.APPLICATION,
                            version=suite_version,
                            publisher="Siemens AG",
                        )
                    ]
                ),
                component=root_app,
            ),
            components=all_components,
            dependencies=dependencies,
        )

        raw_json = JsonV1Dot7(bom).output_as_string()
        bom_dict: Dict[str, Any] = json.loads(raw_json)
        self._enrich_cdx_17_fields(
            bom_dict=bom_dict,
            included_algs=included_algs,
            certs_by_ref={cert.bom_ref: cert for cert in certs},
        )
        return bom_dict

    @staticmethod
    def _enrich_cdx_17_fields(
        bom_dict: Dict[str, Any],
        included_algs: Dict[str, AlgorithmSpec],
        certs_by_ref: Dict[str, ScannedCertificate],
    ) -> None:
        """Apply CycloneDX 1.7-specific schema fields not yet emitted by cyclonedx-python-lib."""
        bom_dict["$schema"] = CDX_17_SCHEMA_URI
        bom_dict["specVersion"] = "1.7"

        for comp in bom_dict.get("components", []):
            ref = comp.get("bom-ref")
            crypto_props = comp.get("cryptoProperties")
            if not isinstance(crypto_props, dict):
                continue

            if ref in included_algs:
                spec = included_algs[ref]
                alg_props = crypto_props.get("algorithmProperties")
                if isinstance(alg_props, dict):
                    if spec.algorithm_family:
                        alg_props["algorithmFamily"] = spec.algorithm_family
                    if spec.elliptic_curve:
                        alg_props["ellipticCurve"] = spec.elliptic_curve

            if ref in certs_by_ref:
                cert = certs_by_ref[ref]
                cert_props = crypto_props.get("certificateProperties")
                if isinstance(cert_props, dict):
                    cert_props["serialNumber"] = cert.serial_number
                    cert_props["fingerprint"] = {
                        "alg": "SHA-256",
                        "content": cert.sha256_fingerprint,
                    }
                    cert_props["certificateState"] = [{"state": cert.certificate_state}]


def _component_identity_keys(comp: Dict[str, Any]) -> List[Tuple[str, ...]]:
    """Compute deduplication identity keys for a CycloneDX component dictionary."""
    keys: List[Tuple[str, ...]] = []
    bom_ref = comp.get("bom-ref")
    if isinstance(bom_ref, str) and bom_ref:
        keys.append(("bom-ref", bom_ref))
    purl = comp.get("purl")
    if isinstance(purl, str) and purl:
        keys.append(("purl", purl))
        if "@" in purl:
            keys.append(("purl-base", purl.split("@", maxsplit=1)[0].lower()))
    comp_type = str(comp.get("type", ""))
    name = str(comp.get("name", "")).strip().lower()
    if comp_type == "library" and name:
        keys.append(("library-name", name))
    crypto_props = comp.get("cryptoProperties")
    if isinstance(crypto_props, dict):
        asset_type = str(crypto_props.get("assetType", ""))
        oid = str(crypto_props.get("oid", ""))
        if asset_type == "certificate":
            fp = crypto_props.get("certificateProperties", {}).get("fingerprint", {}).get("content")
            if fp:
                keys.append(("cert-fp", str(fp).lower()))
        elif asset_type and oid:
            keys.append(("crypto-oid", asset_type, oid, name))
        elif asset_type and name:
            keys.append(("crypto-name", asset_type, name))
    return keys


def _merge_properties(target: Dict[str, Any], incoming: Dict[str, Any]) -> None:
    """Merge non-duplicate CycloneDX ``properties`` from *incoming* into *target*."""
    existing_props = target.get("properties") or []
    incoming_props = incoming.get("properties") or []
    if not incoming_props:
        return
    seen = {(p.get("name"), p.get("value")) for p in existing_props if isinstance(p, dict)}
    merged = list(existing_props)
    for prop in incoming_props:
        if not isinstance(prop, dict):
            continue
        key = (prop.get("name"), prop.get("value"))
        if key not in seen:
            seen.add(key)
            merged.append(copy.deepcopy(prop))
    if merged:
        target["properties"] = merged


def merge_cyclonedx_boms(base_bom: Dict[str, Any], external_boms: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge external CycloneDX SBOM/CBOM JSON payloads into *base_bom* with deduplication."""
    merged = copy.deepcopy(base_bom)
    merged["$schema"] = CDX_17_SCHEMA_URI
    merged["specVersion"] = "1.7"

    components: List[Dict[str, Any]] = list(merged.get("components", []))
    key_to_comp: Dict[Tuple[str, ...], Dict[str, Any]] = {}
    known_refs: Set[str] = set()

    meta_comp = merged.get("metadata", {}).get("component")
    if isinstance(meta_comp, dict) and isinstance(meta_comp.get("bom-ref"), str):
        known_refs.add(meta_comp["bom-ref"])

    for comp in components:
        ref = comp.get("bom-ref")
        if isinstance(ref, str) and ref:
            known_refs.add(ref)
        for ident in _component_identity_keys(comp):
            key_to_comp.setdefault(ident, comp)

    dep_map: Dict[str, Set[str]] = {}
    for dep in merged.get("dependencies", []):
        src = dep.get("ref")
        if isinstance(src, str) and src:
            dep_map.setdefault(src, set()).update(
                tgt for tgt in dep.get("dependsOn", []) if isinstance(tgt, str) and tgt
            )

    for ext_bom in external_boms:
        ref_remap: Dict[str, str] = {}
        ext_meta_comp = ext_bom.get("metadata", {}).get("component")
        if isinstance(ext_meta_comp, dict) and isinstance(ext_meta_comp.get("bom-ref"), str):
            ref_remap[ext_meta_comp["bom-ref"]] = APP_BOM_REF

        for ext_comp in ext_bom.get("components", []):
            if not isinstance(ext_comp, dict):
                continue
            ext_ref = ext_comp.get("bom-ref")
            matched: Optional[Dict[str, Any]] = None
            for ident in _component_identity_keys(ext_comp):
                if ident in key_to_comp:
                    matched = key_to_comp[ident]
                    break

            if matched is not None:
                _merge_properties(matched, ext_comp)
                if not matched.get("version") and ext_comp.get("version"):
                    matched["version"] = ext_comp["version"]
                if isinstance(ext_ref, str) and isinstance(matched.get("bom-ref"), str):
                    ref_remap[ext_ref] = matched["bom-ref"]
                continue

            new_comp = copy.deepcopy(ext_comp)
            new_ref = ext_ref if isinstance(ext_ref, str) and ext_ref else f"ext:{uuid4()}"
            if new_ref in known_refs:
                new_ref = f"{new_ref}:{len(components)}"
            new_comp["bom-ref"] = new_ref
            components.append(new_comp)
            known_refs.add(new_ref)
            if isinstance(ext_ref, str) and ext_ref:
                ref_remap[ext_ref] = new_ref
            for ident in _component_identity_keys(new_comp):
                key_to_comp.setdefault(ident, new_comp)

        for ext_dep in ext_bom.get("dependencies", []):
            raw_src = ext_dep.get("ref")
            if not isinstance(raw_src, str) or not raw_src:
                continue
            mapped_src = ref_remap.get(raw_src, raw_src)
            if mapped_src not in known_refs:
                continue
            targets = dep_map.setdefault(mapped_src, set())
            for raw_tgt in ext_dep.get("dependsOn", []):
                if not isinstance(raw_tgt, str) or not raw_tgt:
                    continue
                mapped_tgt = ref_remap.get(raw_tgt, raw_tgt)
                if mapped_tgt in known_refs and mapped_tgt != mapped_src:
                    targets.add(mapped_tgt)

    merged["components"] = components
    merged["dependencies"] = [
        {"ref": src, "dependsOn": sorted(targets)}
        for src, targets in sorted(dep_map.items())
        if targets
    ]
    return merged


def validate_cbom_json(cbom_json: str) -> None:
    """Validate a CycloneDX 1.7 JSON string strictly against the official schema."""
    validator = JsonStrictValidator(SchemaVersion.V1_7)
    errors = validator.validate_str(cbom_json)
    if errors:
        raise ValueError(f"CycloneDX 1.7 schema validation failed: {errors!r}")


def build_mock_ca_cbom(
    handler: Optional[Any] = None,
    tracker: Optional[RuntimeCryptoTracker] = None,
    options: Optional[CBOMBuildOptions] = None,
    external_boms: Sequence[Dict[str, Any]] = (),
) -> str:
    """Generate, optionally merge, and validate MockCA's CycloneDX 1.7 CBOM JSON."""
    effective_options = options or CBOMBuildOptions()
    builder = MockCACBOMBuilder(handler=handler, tracker=tracker, options=effective_options)
    bom_dict = builder.build_dict()
    if external_boms:
        bom_dict = merge_cyclonedx_boms(bom_dict, external_boms)
    cbom_json = json.dumps(bom_dict, indent=2)
    if effective_options.validate:
        validate_cbom_json(cbom_json)
    return cbom_json


def resolve_oid_for_runtime(oid_str: str) -> Optional[str]:
    """Expose OID resolution helper for runtime tracker integration."""
    return resolve_oid_to_alg_ref(oid_str)
