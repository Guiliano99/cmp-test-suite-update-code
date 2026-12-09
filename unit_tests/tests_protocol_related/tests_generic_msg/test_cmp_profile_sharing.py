# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Check that Robot and Python use the same selected CMP profile."""

import unittest
from pathlib import Path

from robot.api import TestSuite as RobotTestSuite

from resources.cmputils import prepare_pki_message
from resources.profile_config import get_active_profile, set_cmp_profile

RESOURCE = Path(__file__).resolve().parents[3] / "resources" / "keywords.resource"


class TestCMPProfileSharing(unittest.TestCase):
    """Verify Robot setup and Python message generation share a profile."""

    def test_robot_setup_shares_profile_with_python(self):
        """Check default and non-default profiles across the Robot/Python seam."""
        original_profile = get_active_profile().name
        try:
            for name, nonce_size in (("cmp", 16), ("gppcmp", 16), ("ertmscmp", 16), ("custom", 16)):
                with self.subTest(profile=name):
                    suite = RobotTestSuite.from_string(
                        f"""*** Settings ***
Resource    {RESOURCE}
Suite Setup    Set Up Test Suite

*** Test Cases ***
Selected profile is available in Robot
    Should Be Equal    ${{PROFILE.name}}    {name}
    Should Be Equal As Integers    ${{PROFILE.nonce_size}}    {nonce_size}
    ${{active}}=    cmputils.Get Active Profile
    Should Be True    $PROFILE is $active

*** Keywords ***
May Load Cert And Key
    [Arguments]    @{{args}}
    RETURN    ${{None}}    ${{None}}

Set Up CRR Test Cases
    No Operation

Set Up Trusted PKI RA Cert Chain
    No Operation
"""
                    )
                    variables = ["environment:mock_ca", "ISSUED_KEY:existing-key"]
                    if name != "cmp":
                        variables.append(f"CMP_PROFILE:{name}")
                    result = suite.run(
                        variable=variables,
                        output=None,
                        log=None,
                        report=None,
                        console="none",
                    )
                    self.assertEqual(result.return_code, 0, result.suite.tests[0].message)
                    self.assertEqual(get_active_profile().name, name)
                    message = prepare_pki_message()
                    self.assertEqual(len(message["header"]["senderNonce"].asOctets()), nonce_size)
        finally:
            set_cmp_profile(original_profile)
