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

    def test_rejects_forbidden_usage_among_other_usages(self):
        """
        GIVEN a certificate with "digitalSignature", "keyEncipherment" and "keyAgreement"
        WHEN must_not_contain_key_usage forbids "digitalSignature, keyEncipherment"
        THEN BadKeyUsage is raised, although the certificate holds more than the forbidden usages
        """
        cert, _ = build_certificate(key_usage="digitalSignature, keyEncipherment, keyAgreement")
        with self.assertRaises(BadKeyUsage):
            must_not_contain_key_usage(cert=cert, key_usages=self.FORBIDDEN)

    def test_rejects_single_forbidden_usage_among_other_usages(self):
        """
        GIVEN a certificate with "digitalSignature" and "keyEncipherment"
        WHEN must_not_contain_key_usage forbids only "keyEncipherment", as the Robot keywords do
        THEN BadKeyUsage is raised
        """
        cert, _ = build_certificate(key_usage="digitalSignature, keyEncipherment")
        with self.assertRaises(BadKeyUsage):
            must_not_contain_key_usage(cert=cert, key_usages="keyEncipherment")

    def test_accepts_single_forbidden_usage_that_is_not_set(self):
        """
        GIVEN a certificate with only "digitalSignature"
        WHEN must_not_contain_key_usage forbids only "keyEncipherment", as the Robot keywords do
        THEN no exception is raised
        """
        cert, _ = build_certificate(key_usage="digitalSignature")
        must_not_contain_key_usage(cert=cert, key_usages="keyEncipherment")

    def test_ignores_order_and_spacing_of_forbidden_usages(self):
        """
        GIVEN a certificate with only "digitalSignature"
        WHEN the forbidden usages name "keyEncipherment" first, or have no or extra spaces around the comma
        THEN BadKeyUsage is raised for each spelling
        """
        cert, _ = build_certificate(key_usage="digitalSignature")
        for key_usages in [
            "keyEncipherment, digitalSignature",
            "digitalSignature,keyEncipherment",
            " digitalSignature ,  keyEncipherment ",
        ]:
            with self.subTest(key_usages=key_usages):
                with self.assertRaises(BadKeyUsage):
                    must_not_contain_key_usage(cert=cert, key_usages=key_usages)

    def test_accepts_forbidden_usage_beyond_the_encoded_bits(self):
        """
        GIVEN a certificate with only "digitalSignature", whose KeyUsage BIT STRING ends after bit 0
        WHEN must_not_contain_key_usage forbids "decipherOnly" (bit 8), alone or next to "keyEncipherment"
        THEN no exception is raised, as neither forbidden bit is set
        """
        cert, _ = build_certificate(key_usage="digitalSignature")
        for key_usages in ["decipherOnly", "keyEncipherment, decipherOnly"]:
            with self.subTest(key_usages=key_usages):
                must_not_contain_key_usage(cert=cert, key_usages=key_usages)

    def test_rejects_forbidden_usage_that_is_the_last_encoded_bit(self):
        """
        GIVEN a certificate with only "decipherOnly" (bit 8), the last bit of the KeyUsage BIT STRING
        WHEN must_not_contain_key_usage forbids "digitalSignature" and "decipherOnly" in either order
        THEN BadKeyUsage is raised
        """
        cert, _ = build_certificate(key_usage="decipherOnly")
        for key_usages in ["digitalSignature, decipherOnly", "decipherOnly, digitalSignature"]:
            with self.subTest(key_usages=key_usages):
                with self.assertRaises(BadKeyUsage):
                    must_not_contain_key_usage(cert=cert, key_usages=key_usages)

    def test_accepts_cert_without_key_usage_extension(self):
        """
        GIVEN a certificate without a KeyUsage extension
        WHEN must_not_contain_key_usage forbids "digitalSignature, keyEncipherment"
        THEN no exception is raised, as must_be_present is not set
        """
        cert, _ = build_certificate(key_usage=None)
        must_not_contain_key_usage(cert=cert, key_usages=self.FORBIDDEN)

    def test_rejects_cert_without_key_usage_extension_if_it_must_be_present(self):
        """
        GIVEN a certificate without a KeyUsage extension
        WHEN must_not_contain_key_usage is called with must_be_present=True
        THEN BadKeyUsage is raised
        """
        cert, _ = build_certificate(key_usage=None)
        with self.assertRaises(BadKeyUsage):
            must_not_contain_key_usage(cert=cert, key_usages=self.FORBIDDEN, must_be_present=True)

    def test_unknown_usage_name_is_an_error(self):
        """
        GIVEN a certificate with "digitalSignature"
        WHEN the forbidden usages hold an unknown name, a valid name next to an unknown one, or a wrong-case name
        THEN ValueError is raised for each, so a typo can never be accepted as "not forbidden"
        """
        cert, _ = build_certificate(key_usage="digitalSignature")
        for key_usages in ["bogus", "digitalSignature, bogus", "digitalsignature"]:
            with self.subTest(key_usages=key_usages):
                with self.assertRaises(ValueError):
                    must_not_contain_key_usage(cert=cert, key_usages=key_usages)


if __name__ == "__main__":
    unittest.main()
