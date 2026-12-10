# SPDX-FileCopyrightText: Copyright 2025 Siemens AG  # robocop: off=COM04
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Shared setup for the CMP client-side test suites.
...
...                Imported by `basic.robot` (general CMP client tests, aligned with the
...                server-side `tests/basic.robot`).
...
...                Exercises the real `openssl cmp` client against the local Mock CA
...                (http://127.0.0.1:5000/issuing) and validates the on-wire PKIMessages
...                captured via -reqout/-rspout with the keyword libraries of the server
...                tests (`resources/keywords.resource`, `checkutils`, `compareutils`) plus
...                the client-side helpers `cmp_client.py` (command rendering) and
...                `cmp_wire_utils.py` (on-wire assertions).
...
...                Run from `client_tests/` with the Mock CA running:
...                    robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca basic.robot
...
...                The Mock CA allows a public key to be enrolled only once, so every test
...                creates its own key and a unique name, and the suites can run again against
...                the same Mock CA.
...
...                Notes:
...                - MAC-protected operations use the pre-shared key configured below
...                  (CMP_SECRET); the Mock CA enforces sender == senderKID for them, so
...                  every test passes `ref` equal to the common name it enrolls.

Library             OperatingSystem
Library             Process
Library             String
Library             cmp_client.py
Library             ../resources/checkutils.py
Library             ../resources/compareutils.py
Library             cmp_wire_utils.py
Resource            ../resources/keywords.resource


*** Variables ***
${CMP_URL}                  http://127.0.0.1:5000/issuing
${CMP_SECRET}               pass:SiemensIT
${CMP_RECIPIENT}            /CN=Mock-CA
${CMP_CLIENT}               openssl
${OUT_DIR}                  /tmp/cmp_client_tests
${TS}                       ${None}

# RFC 9481 OIDs used for on-wire assertions
@{MSG_MAC_ALG_OIDS}         1.2.840.113533.7.66.13    1.2.840.113549.1.5.14
${OID_IMPLICIT_CONFIRM}     1.3.6.1.5.5.7.4.13


*** Keywords ***
Prepare Output Directory
    [Documentation]    Create the output directory and a run suffix that is unique per suite run.
    Run    mkdir -p ${OUT_DIR}
    ${TS}=    Evaluate    int(__import__('time').time())
    Set Suite Variable    ${TS}  # robocop: off=DEPR05 -- RF 7 VAR cannot execute keyword calls; Set Suite Variable is the functional equivalent

Unique Name
    [Documentation]    Build a unique identifier from the test prefix and the suite timestamp.
    ...                Every test passes its own distinct prefix, and ${TS} is unique per
    ...                suite run, so prefix+TS is unique without embedding the test name.
    [Arguments]    ${prefix}
    RETURN    ${prefix}-${TS}

Run CMP And Assert OK
    [Documentation]    Run the rendered CMP command and assert a successful exit without error output.
    [Arguments]    ${args}
    Run Process    @{args}    stdout=PIPE    stderr=STDOUT    alias=cmp_run
    ${output}=    Wait For Process    cmp_run
    Log    CMP output: ${output.stdout}
    Should Be Equal As Integers    ${output.rc}    0
    ${out}=    Convert To Lowercase    ${output.stdout}
    Should Not Contain    ${out}    error
    RETURN    ${output}

Run CMP And Assert Failure
    [Documentation]    Run the rendered CMP command and assert a non-zero exit with the expected error text.
    [Arguments]    ${args}    ${expected_text}
    Run Process    @{args}    stdout=PIPE    stderr=STDOUT    alias=cmp_run
    ${output}=    Wait For Process    cmp_run
    Log    CMP output: ${output.stdout}
    Should Not Be Equal As Integers    ${output.rc}    0
    ${out}=    Convert To Lowercase    ${output.stdout}
    ${expected_text}=    Convert To Lowercase    ${expected_text}
    Should Contain    ${out}    ${expected_text}
    RETURN    ${output}

Parse PKI Message From File
    [Documentation]    Read a DER-encoded PKIMessage from `path` and return the parsed object.
    [Arguments]    ${path}
    ${data}=    Get Binary File    ${path}
    ${msg}=    Parse PKIMessage    ${data}
    RETURN    ${msg}

Certificate Confirmation Must Be
    [Documentation]    Check a captured certConf (RFC 9483, Section 4.1.1): its certReqId, the status
    ...                the client reports and that the CA answered it with pkiConf. An absent
    ...                statusInfo means accepted.
    [Arguments]    ${certconf_file}    ${pkiconf_file}    ${cert_req_id}    ${status}
    ${conf}=    Parse PKI Message From File    ${certconf_file}
    ${conf_type}=    Get CMP Message Type    ${conf}
    Should Be Equal    ${conf_type}    certConf
    ${count}=    ASN1 Sequence Length    ${conf}    body/certConf
    Should Be Equal As Integers    ${count}    1
    ${req_id}=    Get Asn1 Value As Number    ${conf}    body/certConf/0/certReqId
    Should Be Equal As Integers    ${req_id}    ${cert_req_id}
    ${has_status}=    Asn1 Field Is Set    ${conf}    body/certConf/0/statusInfo
    IF    ${has_status} or '${status}' != 'accepted'
        PKIStatus Must Be    ${conf}    ${status}
    END
    ${pkiconf}=    Parse PKI Message From File    ${pkiconf_file}
    ${pkiconf_type}=    Get CMP Message Type    ${pkiconf}
    Should Be Equal    ${pkiconf_type}    pkiconf
