# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import os
import unittest

from cryptography.hazmat.primitives import serialization
from cryptoutils_py.keyops import compute_ecmqv
from cryptoutils_py.primitives import compute_kdf2

from resources.keyutils import load_private_key_from_file


class TestComputeEcdhMkv(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir_path = "unit_tests/tests_protocol_related/test_kga_logic/tests_kari_related"
        fpath = os.path.join(cls.dir_path, "sender_private_key.der")
        with open(fpath, "rb") as key_file:
            cls.sender_static_key = serialization.load_der_private_key(
                key_file.read(),
                password=None,
            )

        fpath = "data/keys/private-key-ecdsa.pem"
        cls.recipient_private_key = load_private_key_from_file(fpath)
        eph_key_path = os.path.join(cls.dir_path, "sender_ephemeral_private_key.der")
        with open(eph_key_path, "rb") as key_file:
            cls.sender_eph_key = serialization.load_der_private_key(
                key_file.read(),
                password=None,
            )

    def test_compute_ecdh_mvq_sender(self):
        expected_ss = "b6f9d200858b82664f732e79f035851a0ec18682ea4802ff312af84068d15d2c"

        computed_k = compute_ecmqv(
            private_key=self.sender_static_key,
            ephemeral_key=self.sender_static_key,
            peer_public_key=self.recipient_private_key.public_key(),
        )
        out_ss = compute_kdf2("sha256", computed_k, 32)
        self.assertEqual(
            out_ss.hex(),
            expected_ss,
            "Computed MVQ shared secret does not match expected value.",
        )

    def test_compute_ecdh_mvq_recipient(self):
        expected_ss = "b6f9d200858b82664f732e79f035851a0ec18682ea4802ff312af84068d15d2c"

        computed_k = compute_ecmqv(
            private_key=self.recipient_private_key,
            ephemeral_key=self.sender_static_key.public_key(),
            peer_public_key=self.sender_static_key.public_key(),
        )
        out_ss = compute_kdf2("sha256", computed_k, 32)
        self.assertEqual(
            out_ss.hex(),
            expected_ss,
            "Computed MVQ shared secret does not match expected value.",
        )

    def test_sender_compute_ecdh_mvq2(self):
        expected_ss = "437d0665a9e4c5ea7c885653f7f98df4cb739bc1df4d8f7ec53e9de731af0b9d"

        computed_z = compute_ecmqv(
            private_key=self.sender_static_key,
            ephemeral_key=self.sender_eph_key,
            peer_public_key=self.recipient_private_key.public_key(),
        )

        expected_z = "ef6d451ac8d45654f21e877a11e0eef7992dcbf6704422ebd50c8e7c01e0b9b1"
        self.assertEqual(
            computed_z.hex(),
            expected_z,
            "Computed MVQ shared secret does not match expected value.",
        )

        out_ss = compute_kdf2("sha256", computed_z, 32)
        self.assertEqual(
            out_ss.hex(),
            expected_ss,
            "Computed MVQ shared secret does not match expected value.",
        )

    def test_recipient_compute_ecdh_mvq2(self):
        expected_ss = "437d0665a9e4c5ea7c885653f7f98df4cb739bc1df4d8f7ec53e9de731af0b9d"

        computed_k = compute_ecmqv(
            private_key=self.recipient_private_key,
            ephemeral_key=self.sender_eph_key.public_key(),
            peer_public_key=self.sender_static_key.public_key(),
        )
        out_ss = compute_kdf2("sha256", computed_k, 32)
        self.assertEqual(
            out_ss.hex(),
            expected_ss,
            "Computed MVQ shared secret does not match expected value.",
        )
