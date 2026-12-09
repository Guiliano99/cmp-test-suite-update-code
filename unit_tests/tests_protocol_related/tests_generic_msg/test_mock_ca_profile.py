# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
# SPDX-License-Identifier: Apache-2.0

"""Exercise the shared profile with a separately started Mock CA on loopback."""

import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

from pyasn1.codec.der import encoder
from pyasn1_alt_modules import rfc9480

from resources import asn1utils, checkutils, cmputils, general_msg_utils, keyutils, profile_config, protectionutils

ROOT = Path(__file__).resolve().parents[3]
PROFILE = """CMP_PROFILE_SETTINGS:
  name: loopback
  nonce_size: 24
  tx_id_size: 20
  lightweight: true
  enforce_rfc9481: true
"""
SECRET = b"SiemensIT"  # Test fixture secret for the Mock CA only.
SENDER = "CN=CloudCA-Integration-Test-User"
RECIPIENT = "CN=CloudPKI-Integration-Test"


class TestMockCAProfile(unittest.TestCase):
    """Test a real HTTP enrollment and confirmation and profile policy rejections."""

    def _post(self, url, message):
        request = Request(url + "/issuing", encoder.encode(message), {"Content-Type": "application/pkixcmp"})
        with urlopen(request, timeout=25) as response:
            return cmputils.parse_pkimessage(response.read())

    def _start_ca(self, directory, profile_file):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        logfile = directory / "mock-ca.log"
        with logfile.open("wb") as log:
            process = subprocess.Popen(
                [sys.executable, "mock_ca/ca_handler.py", "--host", "127.0.0.1", "--port", str(port),
                 "--profile-file", str(profile_file)], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
            )
        self.addCleanup(self._stop_ca, process)
        url = f"http://127.0.0.1:{port}"
        # CI can start this alongside many CPU-intensive cryptographic tests.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and process.poll() is None:
            try:
                with urlopen(url + "/root-cert", timeout=0.5) as response:
                    if response.status == 200 and process.poll() is None:
                        return url
            except OSError:
                time.sleep(0.1)
        self.fail(f"Mock CA startup failed: {logfile.read_text(encoding='utf-8')}")

    @staticmethod
    def _stop_ca(process):
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    @staticmethod
    def _enrollment(key, sender_nonce=None, protection="password_based_mac"):
        ir = cmputils.build_ir_from_key(
            key, common_name="CN=CMP profile integration", sender=SENDER, recipient=RECIPIENT,
            sender_nonce=sender_nonce, for_mac=True, implicit_confirm=False,
        )
        return protectionutils.protect_pkimessage(ir, protection, password=SECRET)

    def _assert_rejected_with(self, reply, bit):
        self.assertEqual(cmputils.get_cmp_message_type(reply), "error", reply.prettyPrint())
        status = reply["body"]["error"]["pKIStatusInfo"]
        self.assertEqual(int(status["status"]), int(rfc9480.PKIStatus("rejection")))
        self.assertIn(bit, asn1utils.get_set_bitstring_names(status["failInfo"]))

    def test_profile_applies_to_a_separate_mock_ca_process(self):
        """GIVEN a standalone client and Mock CA using one profile with unequal sizes.
        WHEN the client enrolls and confirms, then sends incompatible header and MAC choices.
        THEN it receives bound responses and the CA rejects the incompatible choices for the expected reasons.
        """
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            profile_file = directory / "loopback profile.yaml"
            profile_file.write_text(PROFILE, encoding="utf-8")
            url = self._start_ca(directory, profile_file)
            original = profile_config.get_active_profile()
            profile_config.configure_cmp_profile(profile_file)
            self.addCleanup(profile_config._activate, original)
            key = keyutils.generate_key("ecc")
            request = self._enrollment(key)
            reply = self._post(url, request)
            self.assertEqual(cmputils.get_cmp_message_type(reply), "ip", reply.prettyPrint())
            self.assertEqual(cmputils.get_status_from_pkimessage(reply), "accepted", reply.prettyPrint())
            self.assertEqual(len(reply["header"]["senderNonce"].asOctets()), 24)
            self.assertEqual(len(reply["header"]["transactionID"].asOctets()), 20)
            checkutils.validate_transaction_id(reply, request)
            checkutils.validate_sender_and_recipient_nonce(reply, request)
            confirmation = cmputils.build_cert_conf_from_resp(reply, sender=SENDER, recipient=RECIPIENT, for_mac=True)
            self.assertEqual(len(confirmation["header"]["senderNonce"].asOctets()), 24)
            confirmation = protectionutils.protect_pkimessage(confirmation, "password_based_mac", password=SECRET)
            pkiconf = self._post(url, confirmation)
            self.assertEqual(cmputils.get_cmp_message_type(pkiconf), "pkiconf", pkiconf.prettyPrint())
            checkutils.validate_transaction_id(pkiconf, confirmation)
            checkutils.validate_sender_and_recipient_nonce(pkiconf, confirmation)
            bad_size = self._enrollment(key, sender_nonce=b"s" * 16)
            self._assert_rejected_with(self._post(url, bad_size), "badSenderNonce")
            bad_mac = self._enrollment(key, protection="hmac")
            self._assert_rejected_with(self._post(url, bad_mac), "badAlg")
            for name in ("base", "unknown"):
                with self.subTest(cert_profile=name):
                    query = general_msg_utils.build_cmp_general_message(
                        add_messages="get_cert_template", sender=SENDER, recipient=RECIPIENT, for_mac=True,
                    )
                    query = cmputils.patch_generalinfo(query, cert_profile=name)
                    query = protectionutils.protect_pkimessage(query, "password_based_mac", password=SECRET)
                    result = self._post(url, query)
                    if name == "base":
                        self.assertEqual(cmputils.get_cmp_message_type(result), "genp", result.prettyPrint())
                        returned = result["body"]["genp"][0]["infoType"]
                        self.assertEqual(returned, rfc9480.id_it_certReqTemplate)
                    else:
                        self._assert_rejected_with(result, "badRequest")
