# Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from pyasn1.codec.der import decoder
from pyasn1_alt_modules import rfc8018, rfc9480
from resources.cryptoutils_bridge import compute_mac_with_alg_id, get_password_salt, prepare_mac_alg_id
from resources.exceptions import BadAlg, SystemFailure


class TestCryptoUtils(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # used for testing PBMAC1
        cls.predefined_salt = b"1234567890abcdef"

    def test_compute_pbmac1(self):
        """
        GIVEN a message, a key, and a salt.
        WHEN the compute_mac_with_alg_id function is called,
        THEN the result should be the expected MAC.
        """
        alg_id = prepare_mac_alg_id(
            "pbmac1", salt=self.predefined_salt, iterations=262144, length=32, hash_alg="sha512"
        )
        mac = compute_mac_with_alg_id(alg_id, key=b"key", data=b"hello")
        self.assertEqual(
            mac,
            b"\xc3\xe7\xe5S\xa9<mq(j\xda\x95\x11\x86\xf9\xae$l\x14\x84L\x89\xef\x10\xd21vZa\x1c\xf2\x04A\x9d\x940\x0e\x8f&\xd2\x1fDj=\xaf\xb8B\xc8\x99\xdc\xe2\x8cu\xef;9\xa4\xc2s\xcf\x1d\xcaR\xdc",
        )

    def test_pbmac1_salt_from_other_source(self):
        """
        GIVEN the parameters of PBMAC1 with a PBKDF2 salt from `otherSource`.
        WHEN the MAC is computed and the salt is read,
        THEN a SystemFailure with the failinfo `systemFailure` is raised, which is no BadAlg.
        """
        pbmac1 = prepare_mac_alg_id("pbmac1", salt=self.predefined_salt, iterations=1000)
        params, _ = decoder.decode(pbmac1["parameters"], rfc8018.PBMAC1_params())
        pbkdf2_params = rfc8018.PBKDF2_params()
        pbkdf2_params["salt"]["otherSource"]["algorithm"] = rfc8018.id_hmacWithSHA256
        pbkdf2_params["iterationCount"] = 1000
        pbkdf2_params["keyLength"] = 32
        params["keyDerivationFunc"]["parameters"] = pbkdf2_params
        alg_id = rfc9480.AlgorithmIdentifier()
        alg_id["algorithm"] = rfc8018.id_PBMAC1
        alg_id["parameters"] = params
        for func, args in ((compute_mac_with_alg_id, (b"key", b"hello")), (get_password_salt, ())):
            with self.subTest(func=func.__name__), self.assertRaises(SystemFailure) as ctx:
                func(alg_id, *args)
            self.assertEqual(ctx.exception.get_failinfo(), "systemFailure")
            self.assertNotIsInstance(ctx.exception, BadAlg)

    def test_compute_password_based_mac(self):
        """
        GIVEN a password, a salt and the parameters of PasswordBasedMac.
        WHEN the compute_mac_with_alg_id function is called,
        THEN the result should be the expected MAC.
        """
        alg_id = prepare_mac_alg_id("password_based_mac", salt=self.predefined_salt, iterations=1000)
        mac = compute_mac_with_alg_id(alg_id, key=b"key", data=b"hello")
        # Computed with `hashlib` and `hmac`.
        self.assertEqual(mac.hex(), "da7e4faa960123468949d5efee48f9ecc7e78c70abdb06e3b18583e57626f372")

    def test_password_based_mac_with_too_few_iterations(self):
        """
        GIVEN the parameters of PasswordBasedMac with 99 iterations.
        WHEN the MAC is computed,
        THEN a BadAlg exception is raised, because RFC 4211 Section 4.4 requires at least 100.
        """
        alg_id = prepare_mac_alg_id("password_based_mac", salt=self.predefined_salt, iterations=99)
        with self.assertRaises(BadAlg):
            compute_mac_with_alg_id(alg_id, key=b"key", data=b"hello")

    def test_aes_gmac_tag_length(self):
        """
        GIVEN an AES-GMAC AlgorithmIdentifier without a `length`.
        WHEN the MAC is computed,
        THEN it has 12 octets, which is the default of RFC 9044.
        """
        alg_id = prepare_mac_alg_id("aes256_gmac")
        self.assertEqual(len(compute_mac_with_alg_id(alg_id, key=bytes(32), data=b"hello")), 12)


if __name__ == "__main__":
    unittest.main()
