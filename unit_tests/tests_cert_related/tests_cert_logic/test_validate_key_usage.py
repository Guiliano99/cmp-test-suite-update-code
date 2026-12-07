# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from resources.certbuildutils import build_certificate
from resources.certutils import must_not_contain_key_usage, validate_key_usage
from resources.exceptions import NotAuthorized, BadKeyUsage
from resources.suiteenums import KeyUsageStrictness


class TestValidateKeyUsage(unittest.TestCase):
    def setUp(self):
        # Prepare certificates with specific key usages for testing
        cert_valid, _ = build_certificate(include_ski=True, key_usage="digitalSignature")
        self.cert_valid = cert_valid

        # Certificate with different key usage
        self.cert_different_usage, _ = build_certificate(include_ski=True, key_usage="keyAgreement")

    def test_validate_correct_usage(self):
        """
        GIVEN a certificate with the "digitalSignature" key usage
        WHEN validate_key_usage is called with strictness=STRICT and key_usages="digitalSignature"
        THEN the validation should pass without any errors
        """
        try:
            validate_key_usage(
                cert=self.cert_valid, strictness=KeyUsageStrictness.STRICT.value, key_usages="digitalSignature"
            )
        except ValueError as e:
            self.fail(f"validate_key_usage raised ValueError unexpectedly: {e}")

    def test_validate_incorrect_usage(self):
        """
        GIVEN a certificate with an incorrect key usage ("keyAgreement")
        WHEN validate_key_usage is called with strictness=LAX and key_usages="digitalSignature"
        THEN a ValueError should be raised indicating the key usage is invalid
        """
        with self.assertRaises(NotAuthorized):
            validate_key_usage(
                cert=self.cert_different_usage, strictness=KeyUsageStrictness.LAX.value, key_usages="digitalSignature"
            )

    def test_validate_no_key_usage_extension(self):
        """
        GIVEN a certificate without a KeyUsage extension
        WHEN validate_key_usage is called with strictness=STRICT and key_usages="digitalSignature"
        THEN a ValueError should be raised indicating the KeyUsage extension is missing
        """
        # Build a certificate without KeyUsage extension
        cert_no_usage, _ = build_certificate(include_ski=True, key_usage=None)
        with self.assertRaises(BadKeyUsage):
            validate_key_usage(
                cert=cert_no_usage, strictness=KeyUsageStrictness.STRICT.value, key_usages="digitalSignature"
            )

    def test_validate_with_strictness_none(self):
        """
        GIVEN a certificate with an incorrect key usage ("keyAgreement")
        WHEN validate_key_usage is called with strictness=NONE and key_usages="digitalSignature"
        THEN the validation should pass without any errors
        """
        validate_key_usage(
            cert=self.cert_different_usage, strictness=KeyUsageStrictness.NONE.value, key_usages="digitalSignature"
        )


class TestMustNotContainKeyUsage(unittest.TestCase):
    FORBIDDEN = "digitalSignature, keyEncipherment"

    def test_accepts_cert_without_forbidden_usage(self):
        """
        GIVEN a certificate with only the "keyAgreement" key usage
        WHEN must_not_contain_key_usage forbids "digitalSignature, keyEncipherment"
        THEN no exception is raised
        """
        cert, _ = build_certificate(key_usage="keyAgreement")
        must_not_contain_key_usage(cert=cert, key_usages=self.FORBIDDEN)

    def test_rejects_cert_with_any_forbidden_usage(self):
        """
        GIVEN certificates with "digitalSignature", "keyEncipherment", or both
        WHEN must_not_contain_key_usage forbids "digitalSignature, keyEncipherment"
        THEN BadKeyUsage is raised for each certificate
        """
        for key_usage in ["digitalSignature", "keyEncipherment", self.FORBIDDEN]:
            with self.subTest(key_usage=key_usage):
                cert, _ = build_certificate(key_usage=key_usage)
                with self.assertRaises(BadKeyUsage):
                    must_not_contain_key_usage(cert=cert, key_usages=self.FORBIDDEN)


if __name__ == "__main__":
    unittest.main()
