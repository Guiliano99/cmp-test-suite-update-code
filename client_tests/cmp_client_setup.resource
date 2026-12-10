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
