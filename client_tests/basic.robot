# SPDX-FileCopyrightText: Copyright 2025 Siemens AG  # robocop: off=COM04
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       General tests for the CMP client, not necessarily specific to the
...                lightweight profile. Aligned with the server-side `tests/basic.robot`:
...                the `openssl cmp` client is run against the Mock CA and both its exit
...                status and the PKIMessages captured on the wire (-reqout/-rspout) are
...                checked against RFC 9483.
...
...                Tests specific to the lightweight CMP profile live in `lwcmp.robot`.
...
...                Run from `client_tests/` against a fresh Mock CA with:
...                    robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca basic.robot

Resource            cmp_client_setup.resource

Suite Setup         Prepare Output Directory
Test Tags           ir    mac


*** Test Cases ***
IR 01 - Valid MAC-Protected IR Should Succeed And Be Conformant On The Wire
    [Documentation]    According to RFC 9483, Section 4.1.1, a new end entity enrolls with an
    ...                initialization request (ir). This test sends a MAC-protected ir with
    ...                implicitConfirm and validates the on-wire request and response:
    ...                - Section 3.1: pvno=2 (H-01), transactionID 128 bits and echoed (H-09),
    ...                  fresh 128-bit senderNonce (H-10), recipNonce echoes the request
    ...                  senderNonce and is absent in the first message (H-11),
    ...                  implicitConfirm value is NULL (H-12, H-13).
    ...                - Section 4.1.1: exactly one CertReqMsg with certReqId 0 (N1-03).
    ...                - Section 4.1.5: all messages MAC-protected with a registered
    ...                  MSG_MAC_ALG (N5-02, N5-05) and sender/senderKID carrying the
    ...                  shared-secret name (N5-03).
    ...                - Section 4.1: public key and subject present in certTemplate (G-02).
    ...                - Section 3.2: protection present (P-02).
    [Tags]    positive    rfc9483
    ${cn}=    Unique Name    ir
    VAR    ${key}=    ${OUT_DIR}/${cn}.key
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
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
    ...    reqout=${reqout}
    ...    rspout=${rspout}
    Run CMP And Assert OK    ${args}
    File Should Exist    ${cert}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    # H-01: pvno=2 for non-EnvelopedData messages
    ${pvno}=    Get Asn1 Value As Number    ${req}    header.pvno
    Should Be Equal As Integers    ${pvno}    2
    # N1-03: ir contains exactly one CertReqMsg with certReqId 0
    ${n}=    ASN1 Sequence Length    ${req}    body/ir
    Should Be Equal As Integers    ${n}    1
    ${req_id}=    Get Asn1 Value As Number    ${req}    body/ir/0/certReq/certReqId
    Should Be Equal As Integers    ${req_id}    0
    # H-09: transactionID 128 bits, echoed in the response
    ${req_tx_len}=    ASN1 Byte Length    ${req}    header.transactionID
    ${_rsp_tx_len}=    ASN1 Byte Length    ${rsp}    header.transactionID
    Should Be True    ${req_tx_len} >= 16
    ${req_tx}=    Get Asn1 Value As Bytes    ${req}    header.transactionID
    ${rsp_tx}=    Get Asn1 Value As Bytes    ${rsp}    header.transactionID
    Should Be Equal    ${req_tx}    ${rsp_tx}
    # H-10: fresh 128-bit senderNonce in both messages
    ${req_sn_len}=    ASN1 Byte Length    ${req}    header.senderNonce
    ${rsp_sn_len}=    ASN1 Byte Length    ${rsp}    header.senderNonce
    Should Be True    ${req_sn_len} >= 16
    Should Be True    ${rsp_sn_len} >= 16
    ${req_sn}=    Get Asn1 Value As Bytes    ${req}    header.senderNonce
    SenderNonce Must Be At Least 128 Bits Long    ${rsp}
    # H-11: recipNonce absent in the first message, echoes the request
    # senderNonce in the response (the response's own senderNonce is a fresh,
    # unrelated nonce and is NOT expected to equal the request senderNonce).
    ${rn_set}=    Asn1 Field Is Set    ${req}    header.recipNonce
    Should Not Be True    ${rn_set}
    ${rsp_rn}=    Get Asn1 Value As Bytes    ${rsp}    header.recipNonce
    Should Be Equal    ${rsp_rn}    ${req_sn}
    # H-12 / H-13: implicitConfirm requested and its value is NULL
    ${has_ic}=    Find OID In General Info    ${req}    ${OID_IMPLICIT_CONFIRM}
    Should Be True    ${has_ic}
    Check implicitconfirm In generalInfo    ${req}  # robocop: off=NAME18 -- keyword is declared with this name in resources/checkutils.py
    # G-02: public key and subject present in certTemplate
    ${sub_set}=    Asn1 Field Is Set    ${req}    body/ir/0/certReq/certTemplate/subject
    Should Be True    ${sub_set}
    ${pub_set}=    Asn1 Field Is Set    ${req}    body/ir/0/certReq/certTemplate/publicKey
    Should Be True    ${pub_set}
    # P-02: request is protected
    ${prot_set}=    Asn1 Field Is Set    ${req}    protection
    Should Be True    ${prot_set}
    # N5-02 / N5-05: MAC-based protection with a registered MSG_MAC_ALG, PasswordBasedMac or
    # PBMAC1 (RFC 9481, Section 6.1)
    ${prot_type}=    Get Protection Type From PKIMessage    ${req}
    Should Be Equal    ${prot_type}    mac
    ${mac_oid}=    Get Asn1 Value As String    ${req}    header.protectionAlg.algorithm
    Should Contain    ${MSG_MAC_ALG_OIDS}    ${mac_oid}
    # Section 3.1: the recipient is the one the client was told to use
    ${recipient}=    Get Asn1 Value As String    ${req}    header.recipient.directoryName.rdnSequence/0/0.value
    ...    decode=True
    Should Be Equal    /CN=${recipient}    ${CMP_RECIPIENT}
    # N5-03: sender and senderKID carry the shared-secret name
    ${sender}=    PKIMessage Sender Name    ${req}
    Should Be Equal    ${sender}    ${cn}
    ${skid}=    Get Asn1 Value As String    ${req}    header.senderKID
    Should Be Equal    ${skid}    ${cn}
    # L-05 / L-06: response type matches the request (ip) and is accepted
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    ip
    ${status}=    Get Status From PKIMessage    ${rsp}
    Should Be Equal    ${status}    accepted

IR 02 - IR With Wrong Shared Secret Should Fail MAC Validation
    [Documentation]    According to RFC 9483, Section 3.5 and 4.1.5, a message whose MAC
    ...                protection does not validate MUST be rejected. The client must fail
    ...                the operation with a MAC validation error and must not produce a
    ...                certificate.
    [Tags]    negative    secret
    ${cn}=    Unique Name    ir02
    VAR    ${key}=    ${OUT_DIR}/${cn}.key
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    Run    openssl genrsa -out ${key} 2048
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=ir
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    subject=/CN=${cn}
    ...    secret=pass:WrongSharedSecret
    ...    recipient=${CMP_RECIPIENT}
    ...    newkey=${key}
    ...    certout=${cert}
    Run CMP And Assert Failure    ${args}    wrong pbm value
    File Should Not Exist    ${cert}

IR 03 - Issued Certificate Is Parseable And Matches The Request
    [Documentation]    According to RFC 9483, Section 4.1.1, a successful initialization
    ...                request yields a certificate. Beyond the exit code, the client must
    ...                deliver the right one and confirm it:
    ...                - Section 4.1 (L-01): the public key in the issued certificate
    ...                  matches the key used in the request (IR 04 checks that the client
    ...                  detects another key).
    ...                - Section 4.1.1 (L-02): the subject matches the requested subject.
    ...                - Section 3.3 (E-03): extraCerts carries the chain of the newly issued
    ...                  certificate.
    ...                - Section 4.1.1 (G-01, N1-05): no `-implicit_confirm` is passed, so the
    ...                  client sends certConf with certReqId 0 and the CA answers pkiConf.
    [Tags]    positive    validation    certconf
    ${cn}=    Unique Name    ir03
    VAR    ${key}=    ${OUT_DIR}/${cn}.key
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    VAR    ${certconf}=    ${OUT_DIR}/${cn}.certconf
    VAR    ${pkiconf}=    ${OUT_DIR}/${cn}.pkiconf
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
    ...    reqout=${reqout},${certconf}
    ...    rspout=${rspout},${pkiconf}
    Run CMP And Assert OK    ${args}
    File Should Exist    ${cert}
    ${pem}=    Get File    ${cert}
    Should Contain    ${pem}    BEGIN CERTIFICATE
    Should Contain    ${pem}    END CERTIFICATE
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${cert_template}=    Get Asn1 Value    ${req}    body/ir/0/certReq/certTemplate
    ${req_key}=    Get PublicKey From CertTemplate    ${cert_template}
    # L-01: the public key in the issued certificate MUST match the key used in the
    # request (the LwCMP client check that a substituted public key is detected);
    # raises if the keys differ.
    ${issued}=    Get Cert From PKIMessage    ${rsp}
    Validate Certificate Public Key    ${issued}    ${req_key}
    # L-02: issued subject equals the requested subject
    ${req_sub}=    CertTemplate Subject CN    ${req}
    ${cert_sub}=    Certificate Subject CN    ${issued}
    Should Be Equal    ${req_sub}    ${cert_sub}
    # E-03: chain of the newly issued certificate present in extraCerts
    Validate extraCerts    ${rsp}
    # G-01 / N1-05: explicit confirmation of the certificate
    Certificate Confirmation Must Be    ${certconf}    ${pkiconf}    cert_req_id=0    status=accepted

IR 04 - Certificate For A Different Public Key Should Be Rejected By The Client
    [Documentation]    According to RFC 9483, Section 4.1.1, an end entity that rejects a newly
    ...                issued certificate reports this with a certConf message with status
    ...                rejection. The client MUST reject a certificate that does not contain its
    ...                own public key (L-01).
    ...                The wrong certificate is provoked without changing the CA: a request for a
    ...                second key is recorded with -reqout_only and sent with -reqin while the
    ...                client enrolls the first key, so the CA certifies the second one. The first
    ...                -reqout file then holds the request the client built but did not send, the
    ...                second one the certConf.
    [Tags]    negative    certconf
    ${cn}=    Unique Name    ir04
    VAR    ${key}=    ${OUT_DIR}/${cn}.key
    VAR    ${other_key}=    ${OUT_DIR}/${cn}.other.key
    VAR    ${other_req}=    ${OUT_DIR}/${cn}.other.req
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    VAR    ${certconf}=    ${OUT_DIR}/${cn}.certconf
    VAR    ${pkiconf}=    ${OUT_DIR}/${cn}.pkiconf
    Run    openssl genrsa -out ${key} 2048
    Run    openssl genrsa -out ${other_key} 2048
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=ir
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    subject=/CN=${cn}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    newkey=${other_key}
    ...    certout=${cert}
    ...    reqout_only=${other_req}
    Run CMP And Assert OK    ${args}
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
    ...    reqin=${other_req}
    ...    reqout=${reqout},${certconf}
    ...    rspout=${rspout},${pkiconf}
    Run CMP And Assert Failure    ${args}    public key in new certificate does not match
    File Should Not Exist    ${cert}
    # The CA did certify the second key, so the rejection is about the key
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${issued}=    Get Cert From PKIMessage    ${rsp}
    ${other}=    Load Private Key From File    ${other_key}    password=${None}
    Validate Certificate Public Key    ${issued}    ${other}
    Certificate Confirmation Must Be    ${certconf}    ${pkiconf}    cert_req_id=0    status=rejection
