*** Comments ***
# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0


*** Settings ***
Documentation       Minimal CMP tests.
Library             Collections
Library             OperatingSystem
Library             Process
Library             String
Library             cmp_client.py

Test Tags           p10cr
Suite Setup         Ensure Environment Clean
Test Setup          Ensure Environment Clean


*** Variables ***
${CMP_URL}          http://127.0.0.1:5000/issuing
${CMP_SECRET}       pass:SiemensIT
${CMP_MAC}          hmac-sha1
${CMP_RECIPIENT}    /CN=Mock-CA
${CERT_OUT}         certs/received_cert.pem

# CMP Commands - Adapt these for you cmp client, default is OpenSSL
# CMP_CLIENT variable is always called first in the cli command
${CMP_CLIENT}    openssl
${CERTIFICATION_REQUEST}   p10cr
${KEY_UPDATE_REQUEST}      kur
${REVOCATION_REQUEST}      rr


*** Test Cases ***
# === P10CR Tests ===

P10CR 01 - P10CR Unprotected Request Should Fail
    [Documentation]    Send a P10CR request with `-unprotected_requests` using OpenSSL to simulate missing protection.
    ...
    ...                This test sends a certificate request without MAC or cert protection.
    ...                It includes a valid CSR but disables protection flags.
    ...
    ...                The OpenSSL client should log an error related to missing request protection.
    [Tags]    negative    unprotected
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=${CERTIFICATION_REQUEST}
    ...    server=${CMP_URL}
    ...    ref=P10CR-Client-1
    ...    secret=${CMP_SECRET}
    ...    csr=certs/csr.pem
    ...    unprotected_requests=1

    Run Process    @{args}    stdout=PIPE    stderr=STDOUT    alias=cmp_run
    ${output}=    Wait For Process    cmp_run
    LOG    CMP Request Output: ${output.stdout}
    ${out}=    Convert To Lowercase    ${output.stdout}
    Should Not Be Equal As Integers  ${output.rc}    0
    Should Contain    ${out}    error
    Should Contain    ${out}    protection

P10CR 02 - P10CR With Missing CSR Should Fail

    [Documentation]    Send a P10CR request without a CSR using a CMP client to test input validation.
    ...
    ...                This test omits the `csr` option entirely, resulting in a malformed request.
    ...
    ...                The client should output an error message indicating missing or invalid input.
    [Tags]    negative    malformed
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=${CERTIFICATION_REQUEST}
    ...    server=${CMP_URL}
    ...    ref=P10CR-Client-2
    ...    secret=${CMP_SECRET}

    Run Process    @{args}    stdout=PIPE    stderr=STDOUT    alias=cmp_run
    ${output}=    Wait For Process    cmp_run
    LOG    CMP Request Output: ${output.stdout}
    ${out}=    Convert To Lowercase    ${output.stdout}
    Should Not Be Equal As Integers  ${output.rc}    0
    Should Contain    ${out}    missing
    Should Contain    ${out}    error
    Should Contain    ${out}    csr

P10CR 03 - Valid P10CR With CSR Should Pass
    [Documentation]    Send a valid P10CR request using a CSR and MAC-based protection with OpenSSL CMP client.
    ...
    ...                This test uses a signed CSR (`csr_p10cr-client-3.pem`) and a shared secret
    ...                to authenticate the request. The subject in the CSR matches the subject in the CMP header.
    ...
    ...                OpenSSL takes the `sender` of a P10CR from the CSR subject and ignores `-subject` (it prints a
    ...                warning), so none is passed. The Mock CA requires `senderKID` (`-ref`) to equal the sender,
    ...                so `ref` repeats the CSR common name `p10cr-client-3` exactly, including the lower case.
    [Tags]    positive    validation
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=${CERTIFICATION_REQUEST}
    ...    server=${CMP_URL}
    ...    recipient=${CMP_RECIPIENT}
    ...    ref=p10cr-client-3
    ...    secret=${CMP_SECRET}
    ...    csr=certs/csr_p10cr-client-3.pem
    ...    certout=${CERT_OUT}
    Run Process    @{args}    stdout=PIPE    stderr=STDOUT    alias=cmp_run
    ${output}=    Wait For Process    cmp_run
    LOG    CMP Request Output: ${output.stdout}
    Should Be Equal As Integers  ${output.rc}    0
    Should Not Contain    ${output.stdout.lower()}    error


*** Keywords ***
Ensure Environment Clean
    [Documentation]    Remove leftover certificate files from a previous test run.
    Remove File    certs/received_cert.pem
