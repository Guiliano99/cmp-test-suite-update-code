# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
# SPDX-License-Identifier: Apache-2.0

"""Check startup configuration at the Python and Robot boundaries."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from robot.api import TestSuite as RobotTestSuite

from resources import profile_config

ROOT = Path(__file__).resolve().parents[3]
CUSTOM = """CMP_PROFILE_SETTINGS:
  name: lab
  nonce_size: 24
  tx_id_size: 20
  max_nonce_size: 28
  lightweight: true
  enforce_rfc9481: true
"""


class TestCMPProfileConfig(unittest.TestCase):
    """Validate file selection, schema, and process-local configuration."""

    def test_python_default_outside_repo_without_robot_import(self):
        """GIVEN standalone Python launched from another working directory.
        WHEN the default profile is requested.
        THEN it loads the shipped default and does not import Robot Framework.
        """
        code = (
            "import sys; from resources.profile_config import get_active_profile; "
            "p = get_active_profile(); print(p.name, p.nonce_size, p.tx_id_size, 'robot' in sys.modules)"
        )
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, "-c", code], cwd=directory, env={**os.environ, "PYTHONPATH": str(ROOT)},
                text=True, capture_output=True, check=True, timeout=15,
            )
        self.assertEqual(result.stdout.strip(), "cmp 16 16 False")

    def test_explicit_profile_file_keeps_independent_fields(self):
        """GIVEN a YAML profile with distinct nonce and transaction-ID sizes.
        WHEN a standalone consumer loads that file.
        THEN it gets both sizes, the upper bound, and the algorithm toggle.
        """
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lab profile.yaml"
            path.write_text(CUSTOM, encoding="utf-8")
            profile = profile_config.load_cmp_profile(path)
        self.assertEqual((profile.name, profile.nonce_size, profile.tx_id_size), ("lab", 24, 20))
        self.assertTrue(profile.enforce_rfc9481)
        self.assertTrue(profile.allows_nonce_length(28))
        self.assertFalse(profile.allows_nonce_length(29))
        self.assertFalse(profile.allows_nonce_length(23))

    def test_shipped_profiles_have_the_sizes_of_their_specification(self):
        """Check each shipped profile against the specification it names.

        GIVEN every shipped CMP profile.
        WHEN its file is loaded.
        THEN it carries its preset name and the header sizes in bytes of that specification.
        """
        # RFC 9810 and RFC 4210 (typically 128 bits), RFC 9483 (exactly 128 bits), TS 33.310 (RFC 4210 sizes).
        # Sizes are (nonce_size, tx_id_size, max_nonce_size, min_tx_id_size). TS 33.310 asks for at least 8 bytes.
        expected = {
            "cmp": (16, 16, None, None),
            "lwcmp": (16, 16, 16, None),
            "gppcmp": (16, 16, None, 8),
            "ertmscmp": (16, 16, 16, 1),
            "custom": (16, 16, None, None),
        }
        self.assertEqual(set(profile_config.PROFILES), set(expected))
        for name, sizes in expected.items():
            with self.subTest(profile=name):
                profile = profile_config.load_cmp_profile(profile_config.PROFILES[name])
                found = (profile.nonce_size, profile.tx_id_size, profile.max_nonce_size, profile.min_tx_id_size)
                self.assertEqual((profile.name, *found), (name, *sizes))

    def test_shipped_profiles_link_their_specification(self):
        """Check that each shipped profile points to the document it implements.

        GIVEN every shipped CMP profile.
        WHEN its file is loaded.
        THEN the reference is an https link to its specification, and the custom template has none.
        """
        expected = {
            "cmp": "https://datatracker.ietf.org/doc/rfc9810",
            "lwcmp": "https://datatracker.ietf.org/doc/rfc9483",
            "gppcmp": "https://www.etsi.org/deliver/etsi_ts/133300_133399/133310/",
            "ertmscmp": "https://www.era.europa.eu/system/files/",
            "custom": None,
        }
        self.assertEqual(set(profile_config.PROFILES), set(expected))
        for name, prefix in expected.items():
            with self.subTest(profile=name):
                url = profile_config.load_cmp_profile(profile_config.PROFILES[name]).datatracker_url
                if prefix is None:
                    self.assertIsNone(url)
                else:
                    self.assertTrue(url is not None and url.startswith(prefix), url)

    def test_transaction_id_length_rule(self):
        """Check which transactionID lengths a profile accepts.

        GIVEN a profile without and with a minimum transactionID size.
        WHEN lengths are checked and inconsistent minimums are configured.
        THEN the default is an exact match, a minimum accepts longer IDs, and a bad minimum is rejected.
        """
        exact = profile_config.CMPProfile(name="exact", nonce_size=16, tx_id_size=16)
        self.assertEqual([exact.allows_tx_id_length(size) for size in (15, 16, 17)], [False, True, False])
        self.assertEqual(exact.tx_id_rule, "16 bytes")
        at_least = profile_config.CMPProfile(name="at-least", nonce_size=16, tx_id_size=16, min_tx_id_size=8)
        self.assertEqual([at_least.allows_tx_id_length(size) for size in (7, 8, 64)], [False, True, True])
        self.assertEqual(at_least.tx_id_rule, "at least 8 bytes")
        with self.assertRaisesRegex(ValueError, "min_tx_id_size"):
            profile_config.CMPProfile(name="bad", nonce_size=16, tx_id_size=16, min_tx_id_size=17)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            profile_config.CMPProfile(name="bad", nonce_size=16, tx_id_size=16, min_tx_id_size=0)

    def test_first_message_recip_nonce_rule(self):
        """Check the rule for the recipNonce of a transaction's first message.

        GIVEN every shipped profile, and profiles with a valid and an unknown rule.
        WHEN the rule and the values derived from it are read.
        THEN only gppcmp sends zero bytes and tolerates any value, and an unknown rule is rejected.
        """
        for name, path in profile_config.PROFILES.items():
            with self.subTest(profile=name):
                profile = profile_config.load_cmp_profile(path)
                zero = name == "gppcmp"
                self.assertEqual(profile.first_msg_recip_nonce, "zero" if zero else "absent")
                self.assertEqual(profile.first_msg_recip_nonce_value, bytes(16) if zero else None)
                self.assertEqual(profile.rejects_first_msg_recip_nonce, not zero)
        wide = profile_config.CMPProfile(name="wide", nonce_size=24, tx_id_size=16, first_msg_recip_nonce="zero")
        self.assertEqual(wide.first_msg_recip_nonce_value, bytes(24))
        with self.assertRaisesRegex(ValueError, "first_msg_recip_nonce"):
            profile_config.CMPProfile(name="bad", nonce_size=16, tx_id_size=16, first_msg_recip_nonce="Zero")

    def test_excluded_tags_match_like_robot_tags(self):
        """Check which test tags a profile excludes.

        GIVEN a profile that excludes a plain tag and a wildcard pattern.
        WHEN test tags that differ in case, spaces and underscores are compared.
        THEN they match like Robot tags, other tags pass, and malformed values are rejected.
        """
        profile = profile_config.CMPProfile(
            name="lab", nonce_size=16, tx_id_size=16, excluded_tags=["implicit_confirm", "batch-inner-*"]
        )
        self.assertEqual(profile.excluded_tags, ("implicit_confirm", "batch-inner-*"))
        tags = ["ir", "implicit Confirm", "Batch-Inner-KUR", "batch", "batch-inner"]
        self.assertEqual(profile.excluded_test_tags(tags), ["implicit Confirm", "Batch-Inner-KUR"])
        plain = profile_config.CMPProfile(name="plain", nonce_size=16, tx_id_size=16)
        self.assertEqual(plain.excluded_test_tags(tags), [])
        for bad in ("nested", ["nested", " "], [1], None):
            with self.subTest(excluded_tags=bad), self.assertRaisesRegex(ValueError, "excluded_tags"):
                profile_config.CMPProfile(name="bad", nonce_size=16, tx_id_size=16, excluded_tags=bad)
        with self.assertRaisesRegex(ValueError, "implicit_confirm"):
            profile_config.CMPProfile(name="bad", nonce_size=16, tx_id_size=16, implicit_confirm="no")

    def test_test_directories_apply_the_profile_gate(self):
        """Check the default test setup and variable override that every test directory applies.

        GIVEN a copy of tests/__init__.robot, a child suite whose resource file allows implicitConfirm,
        and a profile with `implicit_confirm: false` and `excluded_tags: [batch-inner-*]`.
        WHEN the directory runs.
        THEN the tagged test is skipped with the reason, the other one sees ALLOW_IMPLICIT_CONFIRM False,
        and all three test directories use the same gate.
        """
        inits = [ROOT / name / "__init__.robot" for name in ("tests", "tests_pq_and_hybrid", "tests_mock_ca")]
        gate = inits[0].read_text(encoding="utf-8").split("Test Setup", 1)[1]
        for path in inits[1:]:
            self.assertIn(gate, path.read_text(encoding="utf-8"), path)
        original = profile_config.get_active_profile()
        self.addCleanup(profile_config._activate, original)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            init = inits[0].read_text(encoding="utf-8")
            init = init.replace("../resources/profile.resource", str(ROOT / "resources/profile.resource"))
            (folder / "__init__.robot").write_text(init, encoding="utf-8")
            (folder / "env.resource").write_text("*** Variables ***\n${ALLOW_IMPLICIT_CONFIRM}    ${True}\n")
            (folder / "child.robot").write_text("""*** Settings ***
Resource    env.resource

*** Test Cases ***
Uses A Batch
    [Tags]    Batch-Inner-IR
    Fail    The profile should have skipped this test.

Confirms Every Certificate
    [Tags]    ir
    Should Be Equal    ${ALLOW_IMPLICIT_CONFIRM}    ${False}
""")
            (folder / "own_setup.robot").write_text(f"""*** Settings ***
Resource    {ROOT / "resources/profile.resource"}
Test Setup    Skip If Excluded By Profile

*** Test Cases ***
Replaces The Default Setup
    [Tags]    batch-inner-kur
    Fail    The profile should have skipped this test.
""")
            path = folder / "profile.yaml"
            path.write_text(CUSTOM + "  implicit_confirm: false\n  excluded_tags: [batch-inner-*]\n", encoding="utf-8")
            options = {"output": None, "log": None, "report": None, "console": "none"}
            result = RobotTestSuite.from_file_system(folder).run(variable=[f"CMP_PROFILE_FILE:{path}"], **options)
        (skipped, kept), (own,) = (suite.tests for suite in result.suite.suites)
        for test in (skipped, own):
            self.assertEqual(test.status, "SKIP", test.message)
            self.assertIn("The lab CMP profile excludes a feature this test uses", test.message)
        self.assertEqual(kept.status, "PASS", kept.message)

    def test_robot_native_file_and_policy_match_python(self):
        """GIVEN an explicit YAML file whose path contains a space.
        WHEN Robot imports the native variable file and configures the suite.
        THEN Robot's active file, both policy flags, and Python's header sizes agree.
        """
        suite = RobotTestSuite.from_string(f"""*** Settings ***
Resource    {ROOT / "resources/profile.resource"}
Suite Setup    Configure Suite CMP Profile

*** Test Cases ***
Explicit Profile Is Active
    Should Be Equal    ${{PROFILE.name}}    lab
    Should Be Equal As Integers    ${{PROFILE.tx_id_size}}    20
    Should Be True    $LWCMP is True and $ENFORCE_RFC9481 is True
""")
        original = profile_config.get_active_profile()
        self.addCleanup(profile_config._activate, original)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lab profile.yaml"
            path.write_text(CUSTOM, encoding="utf-8")
            options = {"output": None, "log": None, "report": None, "console": "none"}
            result = suite.run(variable=[f"CMP_PROFILE_FILE:{path}"], **options)
            self.assertEqual(result.return_code, 0, result.suite.tests[0].message)
            self.assertEqual(profile_config.get_active_profile(), profile_config.load_cmp_profile(path))
            tampered = "CMP_PROFILE_SETTINGS:{'name': 'wrong', 'nonce_size': 24, 'tx_id_size': 20}"
            result = suite.run(variable=[f"CMP_PROFILE_FILE:{path}", tampered], **options)
            self.assertNotEqual(result.return_code, 0)
            self.assertIn("does not match the selected CMP profile file", result.suite.tests[0].message)

    def test_invalid_explicit_file_does_not_fall_back(self):
        """GIVEN missing, malformed, or ambiguous explicit profile files.
        WHEN a consumer tries to activate each file.
        THEN activation fails and the previously configured profile is unchanged.
        """
        original = profile_config.get_active_profile()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.yaml"
            with self.assertRaisesRegex(ValueError, "invalid.yaml"):
                profile_config.configure_cmp_profile(path)
            for raw in ("[invalid", CUSTOM.replace("nonce_size: 24", "nonce_size: true"),
                        CUSTOM + "  tx_id_size: 21\n", CUSTOM + "  typo: true\n"):
                with self.subTest(raw=raw):
                    path.write_text(raw, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "invalid.yaml"):
                        profile_config.configure_cmp_profile(path)
        self.assertIs(profile_config.get_active_profile(), original)
