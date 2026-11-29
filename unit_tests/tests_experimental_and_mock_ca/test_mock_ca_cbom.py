# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for MockCA CycloneDX 1.7 CBOM generation, scanning, merging, and live endpoint."""

import json
import sys
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, Set

import mock_ca.ca_handler as ca_handler_module
from mock_ca.ca_handler import CAHandler, app
from mock_ca.cbom import (
    CBOMBuildOptions,
    RuntimeCryptoTracker,
    build_mock_ca_cbom,
    merge_cyclonedx_boms,
    validate_cbom_json,
)
from mock_ca.cbom.artifact_scanner import scan_cmp_certificate
from mock_ca.client import build_example_rsa_mac_request
from pyasn1.codec.der import encoder

from resources.certutils import parse_certificate
from resources.utils import load_and_decode_pem_file


def _collect_all_bom_refs(bom_dict: Dict[str, Any]) -> Set[str]:
    """Return every component ``bom-ref`` defined in *bom_dict*."""
    refs: Set[str] = set()
    meta_comp = bom_dict.get("metadata", {}).get("component")
    if isinstance(meta_comp, dict) and isinstance(meta_comp.get("bom-ref"), str):
        refs.add(meta_comp["bom-ref"])
    for comp in bom_dict.get("components", []):
        if isinstance(comp, dict) and isinstance(comp.get("bom-ref"), str):
            refs.add(comp["bom-ref"])
    return refs


def _dependency_map(bom_dict: Dict[str, Any]) -> Dict[str, Set[str]]:
    """Return a mapping of source ``bom-ref`` to target ``dependsOn`` refs."""
    deps: Dict[str, Set[str]] = {}
    for entry in bom_dict.get("dependencies", []):
        src = entry.get("ref")
        if isinstance(src, str):
            deps[src] = set(entry.get("dependsOn", []))
    return deps


class TestMockCACBOM(unittest.TestCase):
    """Test suite for MockCA CycloneDX 1.7 CBOM generation and endpoint integration."""

    handler: CAHandler

    @classmethod
    def setUpClass(cls) -> None:
        """Create a shared CAHandler instance for introspection tests."""
        cls.handler = CAHandler()

    def test_full_and_active_cbom_strict_schema_validation(self) -> None:
        """Both full and active CBOMs must validate strictly against CycloneDX 1.7."""
        fixed_ts = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
        for mode in ("full", "active"):
            with self.subTest(mode=mode):
                cbom_json = build_mock_ca_cbom(
                    handler=self.handler,
                    options=CBOMBuildOptions(
                        mode=mode,  # type: ignore[arg-type]
                        validate=True,
                        deterministic_timestamp=fixed_ts,
                    ),
                )
                validate_cbom_json(cbom_json)
                parsed = json.loads(cbom_json)
                self.assertEqual(parsed["specVersion"], "1.7")
                self.assertEqual(parsed["$schema"], "http://cyclonedx.org/schema/bom-1.7.schema.json")

    def test_all_four_crypto_asset_types_and_referential_integrity(self) -> None:
        """CBOM must contain all 4 asset types and zero dangling internal references."""
        cbom_json = build_mock_ca_cbom(
            handler=self.handler,
            options=CBOMBuildOptions(mode="full", validate=True),
        )
        bom = json.loads(cbom_json)
        all_refs = _collect_all_bom_refs(bom)
        asset_types: Set[str] = set()

        for comp in bom.get("components", []):
            crypto_props = comp.get("cryptoProperties")
            if not isinstance(crypto_props, dict):
                continue
            asset_type = crypto_props.get("assetType")
            if isinstance(asset_type, str):
                asset_types.add(asset_type)

            cert_props = crypto_props.get("certificateProperties")
            if isinstance(cert_props, dict):
                sig_ref = cert_props.get("signatureAlgorithmRef")
                pk_ref = cert_props.get("subjectPublicKeyRef")
                self.assertIn(sig_ref, all_refs)
                self.assertIn(pk_ref, all_refs)

            mat_props = crypto_props.get("relatedCryptoMaterialProperties")
            if isinstance(mat_props, dict) and "algorithmRef" in mat_props:
                self.assertIn(mat_props["algorithmRef"], all_refs)

            proto_props = crypto_props.get("protocolProperties")
            if isinstance(proto_props, dict):
                for cref in proto_props.get("cryptoRefArray", []):
                    self.assertIn(cref, all_refs)

        self.assertEqual(
            asset_types,
            {"algorithm", "certificate", "protocol", "related-crypto-material"},
        )

        for dep in bom.get("dependencies", []):
            self.assertIn(dep["ref"], all_refs)
            for target in dep.get("dependsOn", []):
                self.assertIn(target, all_refs)

    def test_hybrid_combiner_graph_and_v17_registries(self) -> None:
        """Hybrid combiners and v1.7 registries must encode accurate component edges."""
        bom = json.loads(build_mock_ca_cbom(handler=self.handler, options=CBOMBuildOptions(mode="full", validate=True)))
        comps_by_ref = {c["bom-ref"]: c for c in bom["components"]}
        deps = _dependency_map(bom)

        xwing = comps_by_ref["alg:xwing"]["cryptoProperties"]
        self.assertEqual(xwing["oid"], "1.3.6.1.4.1.62253.25722")
        self.assertEqual(xwing["algorithmProperties"]["primitive"], "combiner")
        self.assertEqual(deps["alg:xwing"], {"alg:ml-kem-768", "alg:x25519", "alg:sha3-256"})

        comp_sig = comps_by_ref["alg:composite-sig-ml-dsa-44-rsa2048-pss"]["cryptoProperties"]
        self.assertEqual(comp_sig["algorithmProperties"]["primitive"], "combiner")
        self.assertEqual(
            deps["alg:composite-sig-ml-dsa-44-rsa2048-pss"],
            {"alg:ml-dsa-44", "alg:rsassa-pss-sha256", "alg:sha-256"},
        )

        ml_kem = comps_by_ref["alg:ml-kem-768"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(ml_kem["algorithmFamily"], "ML-KEM")
        self.assertEqual(ml_kem["nistQuantumSecurityLevel"], 3)

        x25519 = comps_by_ref["alg:x25519"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(x25519["algorithmFamily"], "ECDH")
        self.assertEqual(x25519["ellipticCurve"], "other/Curve25519")

    def test_artifact_scanner_handles_classical_pq_and_hybrid_certs(self) -> None:
        """Scanner must extract classical, PQ, and hybrid certificate metadata accurately."""
        fixtures = [
            ("data/unittest/root_cert_ed25519.pem", "1.3.101.112", "alg:ed25519"),
            ("data/mock_ca/trustanchors/root_ca_cert_rsa.pem", "1.2.840.113549.1.1.1", "alg:rsa"),
            ("data/unittest/pq_root_ca_ml_dsa_44.pem", "2.16.840.1.101.3.4.3.17", "alg:ml-dsa-44"),
            ("data/unittest/ca_encr_cert_ml_kem_768.pem", "2.16.840.1.101.3.4.4.2", "alg:ml-kem-768"),
            ("data/unittest/ca_encr_cert_xwing.pem", "1.3.6.1.4.1.62253.25722", "alg:xwing"),
            (
                "data/unittest/pq_root_ca_composite_sig_rsa2048_ml_dsa_44.pem",
                "1.3.6.1.5.5.7.6.38",
                "alg:composite-sig-ml-dsa-44-rsa2048",
            ),
        ]
        for path, expected_spki_oid, expected_alg_ref in fixtures:
            with self.subTest(path=path):
                cert = parse_certificate(load_and_decode_pem_file(path))
                scanned_cert, pub_mat, _specs = scan_cmp_certificate(cert=cert, role="test-fixture", source_path=path)
                self.assertEqual(len(scanned_cert.sha256_fingerprint), 64)
                self.assertTrue(scanned_cert.serial_number)
                self.assertIn(scanned_cert.certificate_state, {"active", "deactivated", "pre-activation"})
                self.assertEqual(pub_mat.algorithm_oid, expected_spki_oid)
                self.assertEqual(pub_mat.algorithm_ref, expected_alg_ref)

    def test_no_private_key_or_secret_leakage(self) -> None:
        """Private key material and pre-shared secrets must never appear in CBOM JSON."""
        cbom_json = build_mock_ca_cbom(
            handler=self.handler,
            options=CBOMBuildOptions(mode="full", validate=True),
        )
        for forbidden in ("SiemensIT", "BEGIN PRIVATE KEY", "BEGIN EC PRIVATE KEY", "BEGIN RSA PRIVATE KEY"):
            self.assertNotIn(forbidden, cbom_json)

        bom = json.loads(cbom_json)
        for comp in bom["components"]:
            mat = comp.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties")
            if isinstance(mat, dict) and mat.get("type") in {"private-key", "password"}:
                self.assertNotIn("value", mat)

    def test_merge_external_sbom_and_cbom_deduplicates(self) -> None:
        """Merging uv SBOM and cbomkit-theia JSON must deduplicate and stay schema-valid."""
        base_bom = json.loads(
            build_mock_ca_cbom(handler=self.handler, options=CBOMBuildOptions(mode="active", validate=True))
        )
        external_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "component": {
                    "bom-ref": "uv-root",
                    "type": "application",
                    "name": "cmp-test-suite",
                }
            },
            "components": [
                {
                    "bom-ref": "ext-cryptography",
                    "type": "library",
                    "name": "cryptography",
                    "version": "50.0.1",
                    "purl": "pkg:pypi/cryptography@50.0.1",
                },
                {
                    "bom-ref": "ext-pkilint",
                    "type": "library",
                    "name": "pkilint",
                    "version": "0.13.3",
                    "purl": "pkg:pypi/pkilint@0.13.3",
                },
            ],
            "dependencies": [
                {"ref": "uv-root", "dependsOn": ["ext-cryptography", "ext-pkilint"]},
            ],
        }
        external_theia = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "bom-ref": "theia-alg-ml-kem-768",
                    "type": "cryptographic-asset",
                    "name": "ML-KEM-768",
                    "properties": [{"name": "scanner", "value": "cbomkit-theia"}],
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "oid": "2.16.840.1.101.3.4.4.2",
                        "algorithmProperties": {"primitive": "kem"},
                    },
                }
            ],
        }

        merged = merge_cyclonedx_boms(base_bom, [external_sbom, external_theia])
        merged_json = json.dumps(merged, indent=2)
        validate_cbom_json(merged_json)

        crypto_libs = [c for c in merged["components"] if c.get("name") == "cryptography"]
        self.assertEqual(len(crypto_libs), 1)
        pkilint_libs = [c for c in merged["components"] if c.get("name") == "pkilint"]
        self.assertEqual(len(pkilint_libs), 1)
        ml_kem_comps = [
            c
            for c in merged["components"]
            if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
            and c.get("cryptoProperties", {}).get("oid") == "2.16.840.1.101.3.4.4.2"
        ]
        self.assertEqual(len(ml_kem_comps), 1)
        self.assertIn(
            {"name": "scanner", "value": "cbomkit-theia"},
            ml_kem_comps[0].get("properties", []),
        )
        deps = _dependency_map(merged)
        self.assertIn("ext-pkilint", deps["app:siemens-cmp-mock-ca"])

    def test_flask_cbom_endpoint_and_runtime_tracker(self) -> None:
        """GET /cbom must reflect exercised runtime endpoints and algorithms."""
        previous_handler = ca_handler_module.handler
        ca_handler_module.handler = self.handler
        try:
            client = app.test_client()

            crl_resp = client.get("/crl")
            self.assertEqual(crl_resp.status_code, 200)

            pki_msg, _req_key = build_example_rsa_mac_request()
            issuing_resp = client.post("/issuing", data=encoder.encode(pki_msg))
            self.assertEqual(issuing_resp.status_code, 200)

            cbom_resp = client.get("/cbom?mode=active&validate=true")
            self.assertEqual(cbom_resp.status_code, 200)
            self.assertIn("application/vnd.cyclonedx+json", cbom_resp.content_type)
            bom = json.loads(cbom_resp.get_data(as_text=True))
            comps_by_ref = {c["bom-ref"]: c for c in bom["components"]}

            crl_proto_props = {p["name"]: p["value"] for p in comps_by_ref["proto:crl-http:v2"]["properties"]}
            self.assertEqual(crl_proto_props["cmp:usage"], "active")

            pbm_props = {p["name"]: p["value"] for p in comps_by_ref["alg:password-based-mac"]["properties"]}
            self.assertEqual(pbm_props["cmp:usage"], "active")
            self.assertIn("request-protection", pbm_props["cmp:runtime-contexts"])

            bad_resp = client.get("/cbom?mode=invalid")
            self.assertEqual(bad_resp.status_code, 400)
        finally:
            ca_handler_module.handler = previous_handler

    def test_runtime_tracker_imports_without_cyclonedx(self) -> None:
        """RuntimeCryptoTracker must remain usable without optional cyclonedx dependency."""
        tracker = RuntimeCryptoTracker()
        tracker.record_endpoint("/issuing")
        tracker.record_algorithm_oid("1.2.840.113533.7.66.13", context="request-protection")
        snap = tracker.snapshot()
        self.assertIn("/issuing", snap.endpoints)
        self.assertIn("1.2.840.113533.7.66.13", snap.algorithm_oids)
        self.assertNotIn("cyclonedx", sys.modules.get("mock_ca.cbom.runtime_tracker", object()).__dict__)


if __name__ == "__main__":
    unittest.main()
