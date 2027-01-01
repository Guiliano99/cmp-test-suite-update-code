# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from cryptoutils_py.keyops import prepare_mqv_user_keying_material
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc9481
from resources.ca_kga_logic import process_kari
from resources.certbuildutils import generate_certificate
from resources.certutils import parse_certificate
from resources.envdatautils import _compute_kari_sender, _get_kari_oid, prepare_key_agreement_alg_id
from resources.exceptions import BadAlg
from resources.keyutils import generate_key, load_private_key_from_file
from resources.utils import load_and_decode_pem_file


class TestProcessKari(unittest.TestCase):
    def setUp(self):
        self.cmp_prot_cert = parse_certificate(load_and_decode_pem_file("data/unittest/ecc_cert_ski.pem"))
        self.ee_private_key = load_private_key_from_file("data/keys/private-key-ecdsa.pem")

    def test_process_kari_ecdh(self):
        """
        GIVEN a valid ECDH Key Agreement with AES-256 key wrapping.
        WHEN process_kari is called with the correct key encryption algorithm identifier and keys.
        THEN a derived key of correct length (32 bytes) should be returned, and the wrapping
        algorithm should be AES-256.
        """
        key_enc_alg_id = prepare_key_agreement_alg_id(
            rfc9481.dhSinglePass_stdDH_sha256kdf_scheme,
            rfc9481.id_aes256_wrap,
        )

        derived_key= process_kari(
            key_enc_alg_id, self.ee_private_key, ukm=None, cmp_prot_cert=self.cmp_prot_cert
        )
        self.assertEqual(len(derived_key), 32)

    def test_process_kari_mqv(self):
        """
        GIVEN an ECDH Key Agreement using MQV (Menezes–Qu–Vanstone) user keying material and
        AES-256 key wrapping.
        WHEN `process_kari` is called with the key encryption algorithm identifier, the endpoint's private key,
        the encoded MQV user keying material, and the CMP protection certificate.
        THEN a derived key of length 32 bytes should be returned, and the key wrapping algorithm should be
        `id_aes256_wrap`.
        """
        key_enc_alg_id = prepare_key_agreement_alg_id(
            rfc9481.mqvSinglePass_sha256kdf_scheme,
            rfc9481.id_aes256_wrap,
        )

        mqv_ukm = prepare_mqv_user_keying_material(generate_key("ec").public_key())
        derived_key = process_kari(
            key_enc_alg_id, self.ee_private_key, ukm=encoder.encode(mqv_ukm), cmp_prot_cert=self.cmp_prot_cert
        )
        self.assertEqual(len(derived_key), 32)

    def test_sender_and_recipient_derive_same_key(self):
        """
        GIVEN EC keys on different curves and the three key agreement schemes of RFC 5753.
        WHEN the sender and the recipient derive the key encryption key.
        THEN both keys should be equal.
        """
        for curve in ("secp224r1", "secp256r1", "secp384r1", "secp521r1"):
            sender_key = generate_key("ec", curve=curve)
            recip_key = generate_key("ec", curve=curve)
            sender_cert = generate_certificate(private_key=sender_key, signing_key=sender_key)
            for use_mvq, use_cofactor in ((False, False), (False, True), (True, False)):
                with self.subTest(curve=curve, use_mvq=use_mvq, use_cofactor=use_cofactor):
                    options = {"use_mvq": use_mvq, "use_cofactor": use_cofactor, "hash_alg": "sha384"}
                    kek, ukm = _compute_kari_sender(recip_key.public_key(), sender_key, **options)
                    alg_id = prepare_key_agreement_alg_id(_get_kari_oid(recip_key.public_key(), **options))
                    derived_key = process_kari(alg_id, recip_key, ukm=ukm, cmp_prot_cert=sender_cert)
                    self.assertEqual(kek.hex(), derived_key.hex())

    def test_process_kari_key_wrap_with_padding(self):
        """
        GIVEN a key agreement that names AES key wrap with padding (RFC 5649), which the test suite does not support.
        WHEN the key encryption key is derived.
        THEN a BadAlg exception should be raised.
        """
        key_enc_alg_id = prepare_key_agreement_alg_id(
            rfc9481.dhSinglePass_stdDH_sha256kdf_scheme, univ.ObjectIdentifier("2.16.840.1.101.3.4.1.48")
        )
        with self.assertRaises(BadAlg):
            process_kari(key_enc_alg_id, self.ee_private_key, ukm=None, cmp_prot_cert=self.cmp_prot_cert)

    def test_cofactor_is_refused_for_x25519_and_x448(self):
        """
        GIVEN an X25519 or X448 key and the request to use the cofactor.
        WHEN the sender derives the key encryption key.
        THEN a NotImplementedError should be raised.
        """
        for name in ("x25519", "x448"):
            with self.subTest(name=name), self.assertRaises(NotImplementedError):
                _compute_kari_sender(
                    generate_key(name).public_key(), generate_key(name), use_mvq=False, use_cofactor=True
                )


if __name__ == "__main__":
    unittest.main()
