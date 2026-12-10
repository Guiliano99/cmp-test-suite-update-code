# SPDX-FileCopyrightText: Copyright 2025 Siemens AG  # robocop: off=COM04
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Shared setup for the CMP client-side test suites.
...
...                Imported by `basic.robot` (general CMP client tests, aligned with the
...                server-side `tests/basic.robot`) and `lwcmp.robot` (tests specific to the
...                lightweight profile, aligned with `tests/lwcmp.robot`).
...
...                Exercises the real `openssl cmp` client against the local Mock CA
...                (http://127.0.0.1:5000/issuing) and validates the on-wire PKIMessages
...                captured via -reqout/-rspout with the keyword libraries of the server
...                tests (`resources/keywords.resource`, `checkutils`, `compareutils`) plus
...                the client-side helpers `cmp_client.py` (command rendering) and
...                `cmp_wire_utils.py` (on-wire assertions).
...
...                Run from `client_tests/` with the Mock CA running:
...                    robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca basic.robot lwcmp.robot
...
...                The Mock CA allows a public key to be enrolled only once, so every test
...                creates its own key and a unique name, and the suites can run again against
...                the same Mock CA.
...
...                Notes:
...                - MAC-protected operations use the pre-shared key configured below
...                  (CMP_SECRET); the Mock CA enforces sender == senderKID for them, so
...                  every test passes `ref` equal to the common name it enrolls.
...                - Signature-protected operations (kur, rr) are protected with a freshly
...                  enrolled certificate and use `-ignore_keyusage`: the Mock CA signs its
...                  responses with a certificate that lacks the digitalSignature keyUsage
...                  (the `V-12` test in `lwcmp.robot` shows the client rejecting it).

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
${TRUST_ANCHOR}             ../data/unittest/root_cert_ed25519.pem
${OUT_DIR}                  /tmp/cmp_client_tests
${TS}                       ${None}

# OIDs used for on-wire assertions
${OID_IMPLICIT_CONFIRM}         1.3.6.1.5.5.7.4.13
${OID_CA_CERTS}                 1.3.6.1.5.5.7.4.17
${OID_CERT_REQ_TEMPLATE}        1.3.6.1.5.5.7.4.19
${OID_REVOCATION_REASON}        2.5.29.21


*** Keywords ***
Prepare Output Directory
    [Documentation]    Create the output directory and a run suffix that is unique per suite run.
    ...                Also create the directory `Verify Cert Chain OpenSSL` expects relative to the
    ...                working directory (it only creates `data/tmp_cert_check`, not `data`).
    Run    mkdir -p ${OUT_DIR}
    Run    mkdir -p data/tmp_cert_check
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

Enroll Test Certificate
    [Documentation]    Enroll a new certificate with a MAC-protected IR, to be updated or revoked
    ...                by the test. Return the common name, the key file and the certificate file.
    [Arguments]    ${prefix}
    ${cn}=    Unique Name    ${prefix}
    VAR    ${key}=    ${OUT_DIR}/${cn}.key
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    Run    openssl genrsa -out ${key} 2048
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=ir
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    subject=/CN=${cn}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    newkey=${key}
    ...    certout=${cert}
    ...    implicit_confirm=True
    Run CMP And Assert OK    ${args}
    File Should Exist    ${cert}
    RETURN    ${cn}    ${key}    ${cert}

Parse PKI Message From File
    [Documentation]    Read a DER-encoded PKIMessage from `path` and return the parsed object.
    [Arguments]    ${path}
    ${data}=    Get Binary File    ${path}
    ${msg}=    Parse PKIMessage    ${data}
    RETURN    ${msg}
