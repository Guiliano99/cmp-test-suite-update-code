# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from resources.certbuildutils import build_certificate, prepare_cert_template, prepare_extensions
from resources.certutils import is_ca_cert, validate_ca_cross_signed_cert
from resources.keyutils import generate_key
from unit_tests.utils_for_test import load_ca_cert_and_key


class TestIsCaCert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_key("ed25519")
        cls.ca_cert, cls.ca_key = load_ca_cert_and_key()

    def _build_signed_by_root(self, is_ca: bool):
        """Build a certificate signed by the test Root CA, with the BasicConstraints `cA` set to `is_ca`."""
        cert, _ = build_certificate(
            private_key=self.key,
            common_name="CN=Cross Signed CA",
            ca_key=self.ca_key,
            ca_cert=self.ca_cert,
            extensions=prepare_extensions(is_ca=is_ca, key=self.key, ca_key=self.ca_key.public_key()),
        )
        return cert

    def test_ca_false_is_not_a_ca(self):
        """
        GIVEN a certificate whose BasicConstraints extension has `cA` FALSE (the DEFAULT, omitted in DER).
        WHEN is_ca_cert is called,
        THEN False is returned.
        """
        cert, _ = build_certificate(private_key=self.key, extensions=prepare_extensions(is_ca=False))
        self.assertIs(is_ca_cert(cert), False)

    def test_ca_true_is_a_ca(self):
        """
        GIVEN a certificate whose BasicConstraints extension has `cA` TRUE.
        WHEN is_ca_cert is called,
        THEN True is returned.
        """
        cert, _ = build_certificate(private_key=self.key, extensions=prepare_extensions(is_ca=True))
        self.assertIs(is_ca_cert(cert), True)

    def test_cross_signed_cert_with_ca_false_is_rejected(self):
        """
        GIVEN a cross-signed certificate with `cA` FALSE, signed by the test Root CA.
        WHEN validate_ca_cross_signed_cert is called,
        THEN a ValueError is raised, because the cross-signed certificate is not a CA certificate.
        """
        cross_cert = self._build_signed_by_root(is_ca=False)
        template = prepare_cert_template(self.key, subject="CN=Cross Signed CA")
        with self.assertRaisesRegex(ValueError, "The cross-signed certificate is not a CA certificate"):
            validate_ca_cross_signed_cert(cross_cert, template, self.ca_cert)

    def test_issuer_cert_with_ca_false_is_rejected(self):
        """
        GIVEN a cross-signed certificate with `cA` TRUE and an issuer certificate with `cA` FALSE.
        WHEN validate_ca_cross_signed_cert is called,
        THEN a ValueError is raised, because the issuer certificate is not a CA certificate.
        """
        cross_cert = self._build_signed_by_root(is_ca=True)
        issuer_cert, _ = build_certificate(private_key=self.key, extensions=prepare_extensions(is_ca=False))
        template = prepare_cert_template(self.key, subject="CN=Cross Signed CA")
        with self.assertRaisesRegex(ValueError, "The issuer certificate is not a CA certificate"):
            validate_ca_cross_signed_cert(cross_cert, template, issuer_cert)

    def test_cross_signed_cert_with_ca_true_is_accepted(self):
        """
        GIVEN a cross-signed certificate with `cA` TRUE, signed by the test Root CA, which has `cA` TRUE.
        WHEN validate_ca_cross_signed_cert is called,
        THEN no exception is raised.
        """
        cross_cert = self._build_signed_by_root(is_ca=True)
        template = prepare_cert_template(self.key, subject="CN=Cross Signed CA")
        validate_ca_cross_signed_cert(cross_cert, template, self.ca_cert)


if __name__ == "__main__":
    unittest.main()
