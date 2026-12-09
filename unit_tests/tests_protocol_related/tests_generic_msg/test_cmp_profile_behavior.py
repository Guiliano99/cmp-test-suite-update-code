# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for the profile-independent and selected-profile contracts."""

import unittest
from contextlib import contextmanager
from dataclasses import replace
from unittest.mock import patch

from mock_ca.nested_handler import NestedHandler

from resources import ca_ra_utils, checkutils, cmputils, profile_config
from resources.certbuildutils import build_csr
from resources.exceptions import BadRecipientNonce, BadRequest, BadSenderNonce
from resources.general_msg_utils import build_cmp_general_message
from resources.keyutils import generate_key


@contextmanager
def different_sizes():
    """Use distinct nonce and transaction-ID sizes without relying on a sector profile."""
    previous = profile_config.get_active_profile()
    profile = replace(previous, name="different-sizes", nonce_size=24, tx_id_size=20, max_nonce_size=28)
    with patch.object(profile_config, "_active_profile", profile):
        yield


@contextmanager
def zero_first_recip_nonce(**changes):
    """Use the 3GPP rule for a first message's recipNonce, optionally with other profile changes."""
    previous = profile_config.get_active_profile()
    profile = replace(previous, name="zero-recip-nonce", first_msg_recip_nonce="zero", **changes)
    with patch.object(profile_config, "_active_profile", profile):
        yield


def recip_nonce_of(message):
    """Return the recipNonce of a message, or None if the field is absent."""
    field = message["header"]["recipNonce"]
    return field.asOctets() if field.isValue else None


class TestCMPProfileBehavior(unittest.TestCase):
    """Exercise the shared message paths that consume a selected profile."""

    def test_request_validator_uses_selected_sizes(self):
        """GIVEN a request generated under a profile with different field sizes.
        WHEN the CA's shared request validator checks it.
        THEN it accepts those sizes and rejects a default-sized sender nonce.
        """
        with different_sizes():
            good = build_cmp_general_message(add_messages="get_cert_template")
            checkutils.validate_request_message_nonces_and_tx_id(good)
            cmputils.patch_sendernonce(good, sender_nonce=b"n" * 16)
            with self.assertRaises(BadSenderNonce):
                checkutils.validate_request_message_nonces_and_tx_id(good)

    def test_first_messages_carry_the_profile_recip_nonce(self):
        """Check the recipNonce of every kind of first message.

        GIVEN the default rule (absent) and the zero rule with a 24-byte nonce size.
        WHEN an ir, cr, p10cr, rr and genm are built, and a plain header.
        THEN zero bytes are sent only under the zero rule, an explicit value or an exclusion wins,
        and a header that is not built for a first message stays free of the field.
        """
        key = generate_key("ecdsa")
        csr = build_csr(signing_key=key, common_name="CN=Hans")
        builders = {
            "ir": lambda **kw: cmputils.build_ir_from_key(key, **kw),
            "cr": lambda **kw: cmputils.build_cr_from_key(key, **kw),
            "p10cr": lambda **kw: cmputils.build_p10cr_from_csr(csr, **kw),
            "rr": lambda **kw: cmputils.build_cmp_revoke_request(serial_number=1, reason="keyCompromise", **kw),
            "genm": lambda **kw: build_cmp_general_message(add_messages="get_cert_template", **kw),
        }
        for body, build in builders.items():
            with self.subTest(body=body):
                self.assertIsNone(recip_nonce_of(build()))
                with zero_first_recip_nonce(nonce_size=24):
                    self.assertEqual(recip_nonce_of(build()), bytes(24))
                    self.assertEqual(recip_nonce_of(build(recip_nonce=b"r" * 24)), b"r" * 24)
                    self.assertIsNone(recip_nonce_of(build(exclude_fields="recipNonce")))
        with zero_first_recip_nonce():
            self.assertIsNone(recip_nonce_of(cmputils.prepare_pki_message()))

    def test_recipient_disregards_the_first_message_recip_nonce(self):
        """Check how a CA treats the recipNonce of a first message.

        GIVEN a first request with a recipNonce, and the default rule (absent) and the zero rule.
        WHEN the request validator and the response header builder process it.
        THEN absent rejects it, zero accepts any value and never reuses it as the response's senderNonce,
        and a follow-up that carries the CA's own nonce keeps being echoed.
        """
        request = build_cmp_general_message(add_messages="get_cert_template", recip_nonce=b"r" * 16)
        with self.assertRaises(BadRecipientNonce):
            checkutils.validate_request_message_nonces_and_tx_id(request)
        self.assertEqual(ca_ra_utils.set_ca_header_fields(request, {})["sender_nonce"], b"r" * 16)
        with zero_first_recip_nonce():
            checkutils.validate_request_message_nonces_and_tx_id(request)
            fields = ca_ra_utils.set_ca_header_fields(request, {})
            self.assertNotEqual(fields["sender_nonce"], b"r" * 16)
            self.assertEqual(len(fields["sender_nonce"]), 16)
            self.assertEqual(fields["recip_nonce"], request["header"]["senderNonce"].asOctets())
            poll = cmputils.build_polling_request("CN=Hans", "CN=CA", recip_nonce=b"c" * 16)
            self.assertEqual(ca_ra_utils.set_ca_header_fields(poll, {})["sender_nonce"], b"c" * 16)

    def test_nested_requests_follow_the_first_message_recip_nonce_rule(self):
        """Check the recipNonce of the inner messages of an added-protection and a batch request.

        GIVEN nested requests whose inner first messages carry the zero recipNonce of the zero rule.
        WHEN the CA's nested checks process them.
        THEN the default rule (absent) rejects them and the zero rule accepts them.
        """
        key = generate_key("ecdsa")

        def wire(message):
            return cmputils.parse_pkimessage(cmputils.encoder.encode(message))

        def inner():
            return cmputils.build_ir_from_key(key, recip_nonce=bytes(16))

        added = cmputils.build_nested_pkimessage(
            other_messages=[inner()], for_added_protection=True, exclude_fields=None
        )
        batch = cmputils.build_nested_pkimessage(other_messages=[inner(), inner()], exclude_fields=None)
        added, batch = wire(added), wire(batch)
        checks = (
            (checkutils.validate_add_protection_tx_id_and_nonces, added),
            (NestedHandler.check_recip_nonce_is_absent, batch),
        )
        for check, message in checks:
            with self.subTest(check=check.__name__):
                with self.assertRaises(BadRecipientNonce):
                    check(message)
                with zero_first_recip_nonce():
                    check(message)

    def test_nested_patch_uses_both_selected_sizes(self):
        """GIVEN a nested request that needs fresh outer fields.
        WHEN the outer header is patched.
        THEN the ID and nonce use their own configured sizes.
        """
        with different_sizes():
            inner = build_cmp_general_message(add_messages="get_cert_template")
            nested = cmputils.build_nested_pkimessage(other_messages=[inner])
            nested = cmputils.patch_pkimessage_header_with_other_message(nested, for_nested=True)
            self.assertEqual(len(nested["header"]["transactionID"].asOctets()), 20)
            self.assertEqual(len(nested["header"]["senderNonce"].asOctets()), 24)
            self.assertNotEqual(nested["header"]["transactionID"], inner["header"]["transactionID"])
            cmputils.patch_sendernonce(nested, sender_nonce=b"x" * 28)
            checkutils.validate_nested_message_unique_nonces_and_ids(nested, check_recip_nonce=False, check_length=True)
            cmputils.patch_sendernonce(nested, sender_nonce=b"x" * 29)
            with self.assertRaises(BadSenderNonce):
                checkutils.validate_nested_message_unique_nonces_and_ids(
                    nested, check_recip_nonce=False, check_length=True
                )

    def test_fresh_exchange_nonce_keeps_transaction_binding(self):
        """GIVEN a response with distinct configured ID and nonce sizes.
        WHEN a follow-up extracts the exchange fields with a fresh nonce.
        THEN it generates a nonce at the configured size and preserves both echoes.
        """
        with different_sizes():
            response = cmputils.prepare_pki_message(transaction_id=b"t" * 20, sender_nonce=b"s" * 24)
            fields = cmputils.extract_fields_for_exchange(response, use_fresh_nonce=True)
            self.assertEqual(len(fields["sender_nonce"]), 24)
            self.assertEqual(fields["recip_nonce"], b"s" * 24)
            self.assertEqual(fields["transaction_id"], b"t" * 20)

    def test_explicit_nonce_security_argument_remains_in_bits(self):
        """GIVEN an exchange with matching 16-byte nonces.
        WHEN callers explicitly request 128 bits or 192 bits.
        THEN the first succeeds and the second fails the length requirement.
        """
        request = cmputils.prepare_pki_message(sender_nonce=b"n" * 16)
        response = cmputils.prepare_pki_message(sender_nonce=b"s" * 16, recip_nonce=b"n" * 16)
        checkutils.validate_sender_and_recipient_nonce(response, request, nonce_sec=128)
        with self.assertRaisesRegex(checkutils.BadRecipientNonce, "192 bits"):
            checkutils.validate_sender_and_recipient_nonce(response, request, nonce_sec=192)

    def test_profile_minimum_below_128_bits_is_honoured(self):
        """Check that a profile can lower the nonce minimum below the 128-bit default.

        GIVEN a profile that accepts 8-byte nonces and an exchange that uses them.
        WHEN the nonces are validated without an explicit bit count.
        THEN they pass, while an explicit 128 bits still fails.
        """
        profile = replace(profile_config.get_active_profile(), name="short", nonce_size=8, min_nonce_sec=8)
        with patch.object(profile_config, "_active_profile", profile):
            request = cmputils.prepare_pki_message(sender_nonce=b"n" * 8)
            response = cmputils.prepare_pki_message(sender_nonce=b"s" * 8, recip_nonce=b"n" * 8)
            checkutils.validate_sender_and_recipient_nonce(response, request)
            with self.assertRaisesRegex(checkutils.BadRecipientNonce, "128 bits"):
                checkutils.validate_sender_and_recipient_nonce(response, request, nonce_sec=128)

    def test_minimum_transaction_id_size_replaces_the_exact_length_rule(self):
        """Check that a profile minimum for the transactionID accepts longer IDs.

        GIVEN a profile that needs transactionIDs of at least 8 bytes.
        WHEN requests carrying 7, 8 and 40 byte IDs are validated.
        THEN only the 7 byte ID is rejected, by both validators.
        """
        profile = replace(profile_config.get_active_profile(), name="min-tx", min_tx_id_size=8)
        with patch.object(profile_config, "_active_profile", profile):
            message = build_cmp_general_message(add_messages="get_cert_template")
            for size, accepted in ((7, False), (8, True), (40, True)):
                with self.subTest(size=size):
                    cmputils.patch_transaction_id(message, new_id=b"t" * size)
                    if accepted:
                        checkutils.validate_request_message_nonces_and_tx_id(message)
                        checkutils.validate_transaction_id(message)
                        continue
                    with self.assertRaisesRegex(BadRequest, "at least 8 bytes"):
                        checkutils.validate_request_message_nonces_and_tx_id(message)
                    with self.assertRaisesRegex(BadRequest, "at least 64 bits"):
                        checkutils.validate_transaction_id(message)

    def test_generated_unique_values_follow_the_profile_sizes(self):
        """Check the default size of generated unique byte values.

        GIVEN a profile with distinct nonce and transaction-ID sizes.
        WHEN unique byte values are generated with and without an explicit size.
        THEN the default is the nonce size and the transaction-ID size is used on request.
        """
        with different_sizes():
            tx_id_size = profile_config.get_active_profile().tx_id_size
            self.assertEqual({len(value) for value in cmputils.generate_unique_byte_values(4)}, {24})
            self.assertEqual({len(value) for value in cmputils.generate_unique_byte_values(4, tx_id_size)}, {20})

    def test_ca_response_uses_the_selected_nonce_size(self):
        """GIVEN an initial request generated under a 24-byte nonce profile.
        WHEN the CA creates its response header fields.
        THEN its fresh nonce is 24 bytes and the recipient nonce echoes the request.
        """
        with different_sizes():
            request = cmputils.prepare_pki_message()
            fields = ca_ra_utils.set_ca_header_fields(request, {})
            self.assertEqual(len(fields["sender_nonce"]), 24)
            self.assertEqual(fields["recip_nonce"], request["header"]["senderNonce"].asOctets())

    def test_one_known_certificate_profile_for_one_request(self):
        """GIVEN a certificate template query for one known profile.
        WHEN the builder's output is DER round-tripped and validated.
        THEN the positive request passes and an additional profile is rejected.
        """
        message = build_cmp_general_message(add_messages="get_cert_template")
        good = cmputils.parse_pkimessage(cmputils.encoder.encode(cmputils.patch_generalinfo(message, cert_profile="base")))
        self.assertTrue(good["header"]["generalInfo"].isValue)
        checkutils.validate_cert_profile_for_ca(good, cert_profiles=["base"])
        message = build_cmp_general_message(add_messages="get_cert_template")
        bad = cmputils.patch_generalinfo(message, cert_profile="base", neg_info_value=True)
        bad = cmputils.parse_pkimessage(cmputils.encoder.encode(bad))
        with self.assertRaisesRegex(BadRequest, "more.*profile"):
            checkutils.validate_cert_profile_for_ca(bad, cert_profiles=["base"])

    def test_cert_profile_is_not_a_lightweight_ca_certs_option(self):
        """GIVEN a Lightweight CMP general message requesting CA certificates.
        WHEN a certificate profile is present in its DER header.
        THEN the certificate profile is rejected because this is not a template query.
        """
        profile = replace(profile_config.get_active_profile(), lightweight=True)
        message = build_cmp_general_message(add_messages="get_ca_certs")
        message = cmputils.patch_generalinfo(message, cert_profile="base")
        message = cmputils.parse_pkimessage(cmputils.encoder.encode(message))
        with patch.object(profile_config, "_active_profile", profile):
            with self.assertRaisesRegex(BadRequest, "certificate request template"):
                checkutils.validate_cert_profile_for_ca(message, cert_profiles=["base"])
