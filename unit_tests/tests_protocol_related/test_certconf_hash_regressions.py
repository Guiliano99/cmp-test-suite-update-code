# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0
"""CertConf regressions for RFC 9810 section 5.3.18 and RSA-PSS parameters."""

import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import NameOID
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc8017, rfc9480, rfc9481

from resources import ca_ra_utils, cmputils, oid_mapping
from resources.asn1utils import try_decode_pyasn1
from resources.exceptions import BadAlg, BadAsn1Data, BadCertId
from unit_tests.utils_for_test import de_and_encode_pkimessage


class TestCertConfHashRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        # An existing test key keeps the generated fixtures reproducible.
        cls.key = serialization.load_pem_private_key((root / "data/keys/private-key-rsa.pem").read_bytes(), None)
        cls.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CertConf regression CA")])
        cls.cert = cls.certificate(hashes.SHA256())

    @classmethod
    def certificate(cls, digest, pss=False):
        builder = (
            x509.CertificateBuilder()
            .subject_name(cls.name)
            .issuer_name(cls.name)
            .public_key(cls.key.public_key())
            .serial_number(1)
            .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2035, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        )
        options = {}
        if pss:
            options["rsa_padding"] = padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
        certificate = builder.sign(cls.key, digest, **options)
        value, rest = try_decode_pyasn1(certificate.public_bytes(serialization.Encoding.DER), rfc9480.CMPCertificate())
        if rest:
            raise ValueError("Trailing data in the test certificate.")
        return value

    def test_explicit_digest_is_encoded_in_version3(self):
        """
        GIVEN an explicit SHA-512 digest override for a SHA-256-signed certificate.
        WHEN a CMP v3 certConf is built and decoded from DER.
        THEN its CertStatus carries SHA-512 in hashAlg, independently of receiver policy.
        """
        message = cmputils.build_cert_conf(cert=self.cert, hash_alg="sha512", pvno=3)
        decoded = de_and_encode_pkimessage(message)
        self.assertEqual(decoded["header"]["pvno"], 3)
        self.assertEqual(decoded["body"]["certConf"][0]["hashAlg"]["algorithm"], rfc8017.id_sha512)

    def test_nondefault_digest_requires_version3(self):
        """
        GIVEN an explicit digest override different from the certificate signature digest.
        WHEN the direct builder is asked to encode a CMP v2 certConf.
        THEN it rejects the override because CMP v2 cannot signal it.
        """
        with self.assertRaisesRegex(ValueError, "requires CMP version 3"):
            cmputils.build_cert_conf(cert=self.cert, hash_alg="sha512", pvno=2)

    def test_version2_default_digest_does_not_need_hashalg(self):
        """
        GIVEN a SHA-256-signed certificate and a matching explicit digest.
        WHEN the direct builder constructs a CMP v2 certConf.
        THEN CertStatus omits hashAlg.
        """
        message = cmputils.build_cert_conf(cert=self.cert, hash_alg="sha256", pvno=2)
        self.assertFalse(message["body"]["certConf"][0]["hashAlg"].isValue)

    def test_configuration_cannot_replace_wire_digest(self):
        """
        GIVEN a CMP v3 certConf declaring SHA-256 but carrying a SHA-512 certificate hash.
        WHEN the response builder is configured to expect SHA-512.
        THEN it rejects the conflict instead of validating against the configured digest.
        """
        message = cmputils.build_cert_conf(cert=self.cert, hash_alg="sha256", pvno=3)
        message["body"]["certConf"][0]["certHash"] = oid_mapping.compute_hash("sha512", encoder.encode(self.cert))
        with self.assertRaisesRegex(BadCertId, "configured certificate hash algorithm does not match"):
            ca_ra_utils.build_pki_conf_from_cert_conf(message, [self.cert], hash_alg="sha512", set_header_fields=False)

    def test_all_pure_pqc_signature_defaults(self):
        """
        GIVEN synthetic certificate fixtures for the pure ML-DSA and SLH-DSA signature OIDs.
        WHEN the certificate hash helper selects a digest without an override.
        THEN each fixture is hashed with the suite's corresponding digest.
        """
        defaults = [(17, "sha512"), (18, "sha512"), (19, "sha512")]
        defaults += [
            (
                number,
                "sha256" if number < 22 else "sha512" if number < 26 else "shake128" if number < 28 else "shake256",
            )
            for number in range(20, 32)
        ]
        for number, digest in defaults:
            with self.subTest(oid=number):
                fixture, rest = try_decode_pyasn1(encoder.encode(self.cert), rfc9480.CMPCertificate())
                self.assertEqual(rest, b"")
                # These fixtures test OID inference, not PQC signature validation.
                fixture["signatureAlgorithm"]["algorithm"] = univ.ObjectIdentifier(f"2.16.840.1.101.3.4.3.{number}")
                self.assertEqual(
                    cmputils.calculate_cert_hash(fixture), oid_mapping.compute_hash(digest, encoder.encode(fixture))
                )

    def test_pss_uses_signature_parameters(self):
        """
        GIVEN certificates signed with RSA-PSS using SHA-256, SHA-384, or SHA-512.
        WHEN a certConf is built and processed without an explicit confirmation digest.
        THEN it carries the expected certificate hash and the receiver returns pkiconf.
        """
        for digest in [hashes.SHA256(), hashes.SHA384(), hashes.SHA512()]:
            with self.subTest(hash=digest.name):
                cert = self.certificate(digest, pss=True)
                message = de_and_encode_pkimessage(cmputils.build_cert_conf(cert=cert))
                status = message["body"]["certConf"][0]
                self.assertFalse(status["hashAlg"].isValue)
                expected_hash = hashes.Hash(digest)
                expected_hash.update(encoder.encode(cert))
                self.assertEqual(status["certHash"].asOctets(), expected_hash.finalize())
                response = ca_ra_utils.build_pki_conf_from_cert_conf(message, [cert], set_header_fields=False)
                self.assertEqual(response["body"].getName(), "pkiconf")
                self.assertEqual(oid_mapping.get_digest_hash_alg_from_alg_id(cert["signatureAlgorithm"]), digest.name)

    def test_pss_default_hash_is_sha1(self):
        """
        GIVEN present RSA-PSS parameters with the default hashAlgorithm omitted.
        WHEN the signature digest is read from the AlgorithmIdentifier.
        THEN the lookup returns SHA-1.
        """
        algorithm = rfc9480.AlgorithmIdentifier()
        algorithm["algorithm"] = rfc9481.id_RSASSA_PSS
        algorithm["parameters"] = b"\x30\x00"
        self.assertEqual(oid_mapping.get_digest_hash_alg_from_alg_id(algorithm), "sha1")

    def test_pss_rejects_absent_or_trailing_parameters(self):
        """
        GIVEN an RSA-PSS signature AlgorithmIdentifier with absent or trailing parameter data.
        WHEN the signature digest is read.
        THEN it rejects each invalid encoding for the corresponding reason.
        """
        algorithm = rfc9480.AlgorithmIdentifier()
        algorithm["algorithm"] = rfc9481.id_RSASSA_PSS
        with self.assertRaisesRegex(ValueError, "signature parameters must be present"):
            oid_mapping.get_digest_hash_alg_from_alg_id(algorithm)
        algorithm["parameters"] = b"\x30\x00\x00"
        with self.assertRaisesRegex(ValueError, "Trailing data"):
            oid_mapping.get_digest_hash_alg_from_alg_id(algorithm)

    def test_pss_rejects_wrong_parameter_type(self):
        """
        GIVEN an RSA-PSS signature AlgorithmIdentifier with NULL instead of RSASSA-PSS-params.
        WHEN the signature digest is read.
        THEN the shared decoder reports BadAsn1Data.
        """
        algorithm = rfc9480.AlgorithmIdentifier()
        algorithm["algorithm"] = rfc9481.id_RSASSA_PSS
        algorithm["parameters"] = encoder.encode(univ.Null(""))
        with self.assertRaisesRegex(BadAsn1Data, "RSASSA_PSS_params"):
            oid_mapping.get_digest_hash_alg_from_alg_id(algorithm)

    def test_pss_rejects_non_digest_oid(self):
        """
        GIVEN an RSA-PSS hashAlgorithm field identifying a signature or MAC, not a digest.
        WHEN the signature digest is read.
        THEN neither OID is accepted as an RSA-PSS digest.
        """
        algorithm = rfc9480.AlgorithmIdentifier()
        algorithm["algorithm"] = rfc9481.id_RSASSA_PSS
        for oid in (rfc9481.sha256WithRSAEncryption, rfc9481.id_hmacWithSHA256):
            with self.subTest(oid=oid):
                params = rfc8017.RSASSA_PSS_params()
                params["hashAlgorithm"]["algorithm"] = oid
                algorithm["parameters"] = encoder.encode(params)
                with self.assertRaisesRegex(ValueError, "Unsupported RSA-PSS digest algorithm"):
                    oid_mapping.get_digest_hash_alg_from_alg_id(algorithm)

    def test_oob_hash_roundtrip(self):
        """
        GIVEN an OOBCertHash constructed from a self-signed CA certificate.
        WHEN it is encoded and decoded as DER and validated against that certificate.
        THEN the issuer, serial number and hash survive decoding and validation succeeds.
        """
        built = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        oob, rest = try_decode_pyasn1(encoder.encode(built), rfc9480.OOBCertHash())
        self.assertEqual(rest, b"")
        issuer = oob["certId"]["issuer"]
        self.assertEqual(issuer.getName(), "directoryName")
        self.assertEqual(issuer["directoryName"]["rdnSequence"], self.cert["tbsCertificate"]["issuer"]["rdnSequence"])
        self.assertEqual(oob["certId"]["serialNumber"], self.cert["tbsCertificate"]["serialNumber"])
        digest = hashes.Hash(hashes.SHA256())
        digest.update(encoder.encode(self.cert))
        self.assertEqual(oob["hashVal"].asOctets(), digest.finalize())
        # This test isolates hash/CertId handling from certificate profile lint.
        with patch.object(ca_ra_utils.certutils, "validate_certificate_pkilint", return_value=None):
            ca_ra_utils.validate_oob_cert_hash(self.cert, oob)

    def test_oob_rejects_incorrect_certificate_hash(self):
        """
        GIVEN an OOBCertHash whose hashVal does not match the CA certificate.
        WHEN it is validated against that CA certificate.
        THEN validation rejects the hash before checking the certificate profile.
        """
        oob = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        oob["hashVal"] = univ.BitString.fromOctetString(b"\x00" * 32)
        with self.assertRaisesRegex(ValueError, "Invalid OOB cert hash"):
            ca_ra_utils.validate_oob_cert_hash(self.cert, oob)

    def test_oob_certid_is_optional(self):
        """
        GIVEN an OOBCertHash with a valid SHA-256 certificate hash and no certId.
        WHEN it is validated against the CA certificate.
        THEN validation succeeds without checking an issuer or serial number from certId.
        """
        oob = rfc9480.OOBCertHash()
        oob["hashAlg"]["algorithm"] = rfc8017.id_sha256
        oob["hashVal"] = univ.BitString.fromOctetString(oid_mapping.compute_hash("sha256", encoder.encode(self.cert)))
        with patch.object(ca_ra_utils.certutils, "validate_certificate_pkilint", return_value=None):
            ca_ra_utils.validate_oob_cert_hash(self.cert, oob)

    def test_oob_missing_hash_algorithm_is_reported(self):
        """
        GIVEN an OOBCertHash with no hashAlg and no separately configured digest.
        WHEN it is validated against the CA certificate.
        THEN the validator raises BadAlg instead of attempting to read an absent algorithm OID.
        """
        oob = rfc9480.OOBCertHash()
        oob["hashVal"] = univ.BitString.fromOctetString(oid_mapping.compute_hash("sha256", encoder.encode(self.cert)))
        with self.assertRaisesRegex(BadAlg, "OOBCertHash does not specify a hash algorithm"):
            ca_ra_utils.validate_oob_cert_hash(self.cert, oob)
