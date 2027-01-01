# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from resources.cmputils import build_ir_from_key
from resources.cryptoutils_bridge import compute_mac_with_alg_id, prepare_mac_alg_id
from resources.exceptions import BadAlg
from resources.keyutils import load_private_key_from_file
from resources.protectionutils import (
    compute_mac_from_alg_id,
    protect_pkimessage,
    verify_pkimessage_protection,
)


class TestDHBasedMAC(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dhmac_ss = b"A" * 12
        cls.data = b"Hello, World!"


    def test_compute_dh_based_mac_hmac(self):
        """
        GIVEN a shared secret and data.
        WHEN the DHBasedMAC is computed using HMAC,
        THEN the DHBasedMAC is computed correctly.
        """
        # does not need extract logic.
        # to increase the key size.
        alg_id = prepare_mac_alg_id("dh_based_mac", hash_alg="sha1", mac_alg="hmac")
        compute_mac_from_alg_id(key=self.dhmac_ss, alg_id=alg_id, data=self.data)

    def test_compute_dh_based_mac_kmac(self):
        """
        GIVEN a shared secret and data, with a short base key.
        WHEN the DHBasedMAC is computed using KMAC,
        THEN the basekey is extended and the DHBasedMAC is computed correctly.
        """
        with self.assertRaises(BadAlg):
            # to prove that the key needs to be extended.
            too_short_key = b"key"
            compute_mac_with_alg_id(
                prepare_mac_alg_id("kmac", hash_alg="shake256"), key=too_short_key, data=self.data
            )

        alg_id = prepare_mac_alg_id("dh_based_mac", hash_alg="sha256", mac_alg="kmac")
        compute_mac_from_alg_id(key=self.dhmac_ss, alg_id=alg_id, data=self.data)

    def test_compute_dh_based_mac_gmac(self):
        """
        GIVEN a shared secret and data.
        WHEN the DHBasedMAC is computed using AES-GMAC,
        THEN the basekey is extended and the DHBasedMAC is computed correctly.
        """
        alg_id = prepare_mac_alg_id("dh_based_mac", hash_alg="sha1", mac_alg="aes256_gmac")
        compute_mac_from_alg_id(key=self.dhmac_ss, alg_id=alg_id, data=self.data)


    def test_protect_pkimessage_dh_based_mac_default_hash(self):
        """
        GIVEN a PKIMessage, a shared secret and the MACs which DHBasedMac can use.
        WHEN the PKIMessage is protected without a hash algorithm,
        THEN the protection is valid.
        """
        key = load_private_key_from_file("./data/keys/private-key-ecdsa.pem")
        for mac_alg in ("hmac", "kmac", "kmac-shake128", "kmac-shake256", "aes256_gmac"):
            with self.subTest(mac_alg=mac_alg):
                pki_message = build_ir_from_key(key)
                prot_msg = protect_pkimessage(pki_message, "dh", shared_secret=b"Z" * 32, mac_alg=mac_alg)
                verify_pkimessage_protection(prot_msg, shared_secret=b"Z" * 32)

    def test_verify_pkimessage_dh_based_mac(self):
        """
        GIVEN a PKIMessage with a DHBasedMAC protection.
        WHEN the PKIMessage is verified,
        THEN the protection is verified correctly.
        """
        key = load_private_key_from_file("./data/keys/private-key-ecdsa.pem")
        ir = build_ir_from_key(key)
        protected_ir = protect_pkimessage(pki_message=ir,
                                          protection="dh",
                                          shared_secret=self.dhmac_ss,
                                          hash_alg="sha1",
                                          mac_alg="aes256_gmac")

        verify_pkimessage_protection(protected_ir, shared_secret=self.dhmac_ss)
