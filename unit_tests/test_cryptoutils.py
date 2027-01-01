# Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from pyasn1_alt_modules import rfc8018, rfc9480
from resources import cryptoutils
from resources.cryptoutils_bridge import compute_pbmac1, get_password_salt, prepare_pbmac1_parameters
from resources.exceptions import BadAlg, SystemFailure


class TestCryptoUtils(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # used for testing PBMAC1
        cls.predefined_salt = b"1234567890abcdef"

    def test_compute_pbmac1(self):
        """
        GIVEN a message, a key, and a salt.
        WHEN the compute_pbmac1 function is called,
        THEN the result should be the expected MAC.
        """
        alg_id = rfc9480.AlgorithmIdentifier()
        alg_id["algorithm"] = rfc8018.id_PBMAC1
        alg_id["parameters"] = prepare_pbmac1_parameters(self.predefined_salt, 262144, hash_alg="sha512")
        mac = compute_pbmac1(alg_id, password=b"key", data=b"hello")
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
        params = prepare_pbmac1_parameters(self.predefined_salt, 1000)
        pbkdf2_params = rfc8018.PBKDF2_params()
        pbkdf2_params["salt"]["otherSource"]["algorithm"] = rfc8018.id_hmacWithSHA256
        pbkdf2_params["iterationCount"] = 1000
        pbkdf2_params["keyLength"] = 32
        params["keyDerivationFunc"]["parameters"] = pbkdf2_params
        alg_id = rfc9480.AlgorithmIdentifier()
        alg_id["algorithm"] = rfc8018.id_PBMAC1
        alg_id["parameters"] = params
        for func, args in ((compute_pbmac1, (b"key", b"hello")), (get_password_salt, ())):
            with self.subTest(func=func.__name__), self.assertRaises(SystemFailure) as ctx:
                func(alg_id, *args)
            self.assertEqual(ctx.exception.get_failinfo(), "systemFailure")
            self.assertNotIsInstance(ctx.exception, BadAlg)

    def test_compute_password_based_mac(self):
        """
        GIVEN a password, a key, a salt, and a hash algorithm.
        WHEN the compute_password_based_mac function is called,
        THEN the result should be the expected MAC.
        """
        mac = cryptoutils.compute_password_based_mac(
            b"hello", b"key", iterations=5, salt=self.predefined_salt, hash_alg="sha256"
        )
        self.assertEqual(
            mac, b"\xa8$\xe6\x00\x19\xa1\xd2\x1eX\x0f\xb3`\xe9vp\xa6\xbd'\"B\x9a\xfe\xaf\xa7I\x00d\xe3\xb1\x91\n\xf3"
        )


if __name__ == "__main__":
    unittest.main()
