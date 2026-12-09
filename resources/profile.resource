# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Provision the CMP profile without enrolling or contacting a CA.
Variables           ${CMP_PROFILE_FILE}
Library             resources.profile_config

*** Variables ***
${CMP_PROFILE_FILE}     ${CURDIR}/../config/YamlVariables.yaml

*** Keywords ***
Configure Suite CMP Profile
    [Documentation]    Apply the selected profile before the suite builds or validates messages.
    ${legacy_name}=    Get Variable Value    ${CMP_PROFILE}    ${None}
    ${selected_profile}=    Configure Robot Profile    ${CMP_PROFILE_FILE}    ${CMP_PROFILE_SETTINGS}    ${legacy_name}
    VAR    ${PROFILE}    ${selected_profile}    scope=SUITES
    IF    $selected_profile.lightweight is not None
        VAR    ${LWCMP}    ${selected_profile.lightweight}    scope=SUITES
    END
    IF    $selected_profile.enforce_rfc9481 is not None
        VAR    ${ENFORCE_RFC9481}    ${selected_profile.enforce_rfc9481}    scope=SUITES
    END

Skip If First recipNonce Is Disregarded
    [Documentation]    Skip a test that expects the CA to reject a recipNonce in the first message of a transaction
    ...    (RFC 9483 section 3.1). A profile with `first_msg_recip_nonce: zero` (3GPP TS 33.310) has the CA
    ...    disregard that value instead.
    ${profile}=    resources.profile_config.Get Active Profile
    Skip If    not $profile.rejects_first_msg_recip_nonce
    ...    The selected profile has the CA disregard the recipNonce of a first message.

Skip If First recipNonce Is Rejected
    [Documentation]    Skip a test that expects the CA to disregard a recipNonce in the first message of a
    ...    transaction (3GPP TS 33.310). It only applies to a profile with `first_msg_recip_nonce: zero`.
    ${profile}=    resources.profile_config.Get Active Profile
    Skip If    $profile.rejects_first_msg_recip_nonce
    ...    The selected profile has the CA reject a recipNonce in the first message.
