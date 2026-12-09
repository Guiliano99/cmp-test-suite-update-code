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
