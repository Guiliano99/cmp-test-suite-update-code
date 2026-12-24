# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import hashlib
import unittest
from typing import Optional

from pyasn1.type import tag
from pyasn1_alt_modules import rfc5280, rfc5652, rfc9480

from resources.asn1_structures import PKIMessageTMP
from resources.asn1utils import encode_to_der
from resources.ca_ra_utils import build_ip_cmp_message
from resources.certbuildutils import (
    build_certificate,
    prepare_extension_structure,
    prepare_issuer_and_serial_number,
)
from resources.cmputils import parse_pkimessage
from resources.envdatautils import build_env_data_for_exchange
from resources.extra_issuing_logic import validate_kemri_rid_for_encrypted_cert
from resources.keyutils import load_private_key_from_file


class TestValidateKEMRIRidForEncryptedCert(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.kem_key = load_private_key_from_file("data/keys/private-key-ml-kem-768-seed.pem")
        cls.ca_key = load_private_key_from_file("data/keys/private-key-ed25519.pem")
        cls.ca_cert, _ = build_certificate(cls.ca_key, "CN=Test CA", is_ca=True)
        cls.cert_sha1_ski = cls._build_kem_cert(include_ski=True)
        ski = hashlib.sha256(cls.kem_key.public_key().public_bytes_raw()).digest()[:20]
        extensions = rfc9480.Extensions()
        extensions.append(
            prepare_extension_structure(rfc5280.id_ce_subjectKeyIdentifier, rfc5280.SubjectKeyIdentifier(ski))
        )
        cls.cert_sha256_ski = cls._build_kem_cert(extensions=extensions)
        cls.cert_no_ski = cls._build_kem_cert()

    @classmethod
    def _build_kem_cert(cls, **params) -> rfc9480.CMPCertificate:
        """Build a KEM certificate issued by the test CA."""
        cert, _ = build_certificate(
            cls.kem_key, "CN=KEM EE", ca_key=cls.ca_key, ca_cert=cls.ca_cert, serial_number=10, **params
        )
        return cert

    def _build_response(
        self, cert: rfc9480.CMPCertificate, issuer_and_ser: Optional[rfc5652.IssuerAndSerialNumber] = None
    ) -> PKIMessageTMP:
        """Build a parsed `ip` message, which contains the certificate encrypted for the KEM key.

        :param cert: The certificate to encrypt, its SKI is used for the `rid`.
        :param issuer_and_ser: The `IssuerAndSerialNumber` to use for the `rid` instead of the SKI.
        """
        env_data = build_env_data_for_exchange(
            public_key_recip=self.kem_key.public_key(),
            data=encode_to_der(cert),
            cert_sender=cert,
            issuer_and_ser=issuer_and_ser,
            target=rfc5652.EnvelopedData().subtype(implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0)),
        )
        pki_message, _ = build_ip_cmp_message(enc_cert=env_data)
        return parse_pkimessage(encode_to_der(pki_message))

    def test_sha1_ski(self):
        """
        GIVEN an encrypted certificate with a SHA-1 based SKI and a `rid` with the same value.
        WHEN the `rid` is validated against the certificate, or against the key.
        THEN the `rid` is accepted.
        """
        response = self._build_response(self.cert_sha1_ski)
        validate_kemri_rid_for_encrypted_cert(response, cert=self.cert_sha1_ski)
        validate_kemri_rid_for_encrypted_cert(response, key=self.kem_key)

    def test_non_sha1_ski(self):
        """
        GIVEN an encrypted certificate with a SHA-256 based SKI and a `rid` with the same value.
        WHEN the `rid` is validated against the certificate.
        THEN the `rid` is accepted.
        """
        response = self._build_response(self.cert_sha256_ski)
        validate_kemri_rid_for_encrypted_cert(response, cert=self.cert_sha256_ski)

    def test_issuer_and_serial_number(self):
        """
        GIVEN an encrypted certificate and a `rid` with its issuer and serial number.
        WHEN the `rid` is validated against the certificate, or against the issuer and serial number.
        THEN the `rid` is accepted, regardless of whether the certificate contains a SKI.
        """
        for cert in (self.cert_sha1_ski, self.cert_no_ski):
            response = self._build_response(cert, prepare_issuer_and_serial_number(cert=cert))
            validate_kemri_rid_for_encrypted_cert(response, cert=cert)
            validate_kemri_rid_for_encrypted_cert(response, issuer="CN=Test CA", serial_number=10)

    def test_wrong_ski(self):
        """
        GIVEN a `rid` with the SHA-1 based SKI, but the certificate contains a different SKI.
        WHEN the `rid` is validated against the certificate.
        THEN a ValueError is raised.
        """
        response = self._build_response(self.cert_sha1_ski)
        with self.assertRaisesRegex(ValueError, "Expected RecipientIdentifier"):
            validate_kemri_rid_for_encrypted_cert(response, cert=self.cert_sha256_ski)

    def test_wrong_issuer_or_serial_number(self):
        """
        GIVEN a `rid` with either a wrong serial number or a wrong issuer.
        WHEN the `rid` is validated against the certificate.
        THEN a ValueError is raised.
        """
        for wrong_value in ({"modify_serial_number": True}, {"modify_issuer": True}):
            with self.subTest(wrong_value=wrong_value):
                response = self._build_response(
                    self.cert_sha1_ski, prepare_issuer_and_serial_number(self.cert_sha1_ski, **wrong_value)
                )
                with self.assertRaisesRegex(ValueError, "Expected RecipientIdentifier"):
                    validate_kemri_rid_for_encrypted_cert(response, cert=self.cert_sha1_ski)

    def test_cert_without_ski(self):
        """
        GIVEN a `rid` with a SKI, but the certificate does not contain the SKI extension.
        WHEN the `rid` is validated against the certificate.
        THEN a ValueError is raised.
        """
        response = self._build_response(self.cert_sha1_ski)
        with self.assertRaisesRegex(ValueError, "does not contain the SubjectKeyIdentifier extension"):
            validate_kemri_rid_for_encrypted_cert(response, cert=self.cert_no_ski)


if __name__ == "__main__":
    unittest.main()
