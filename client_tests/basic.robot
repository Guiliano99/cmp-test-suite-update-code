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
...                Run from `client_tests/` with the Mock CA running:
...                    robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca basic.robot

Resource            cmp_client_setup.resource

Suite Setup         Prepare Output Directory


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
    [Tags]    ir    mac    positive    rfc9483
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
    [Tags]    ir    mac    negative    secret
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
    [Tags]    ir    mac    positive    validation    certconf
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
    [Tags]    ir    mac    negative    certconf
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

P10CR 01 - Unprotected P10CR Should Fail
    [Documentation]    According to RFC 9483, Section 3.5, a message without protection MUST be
    ...                rejected, and Section 3.6.2 asks for an error message as the answer.
    ...                This test sends a p10cr with -unprotected_requests and checks the
    ...                captured answer of the CA. The exit status alone proves nothing here:
    ...                against the Mock CA the client also fails to validate the response
    ...                protection (see V-12 in `lwcmp.robot`).
    [Tags]    p10cr    negative    unprotected
    ${cn}=    Unique Name    p10cr01
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=p10cr
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    recipient=${CMP_RECIPIENT}
    ...    unprotected_requests=True
    ...    csr=certs/csr_p10cr-client-3.pem
    ...    certout=${cert}
    ...    rspout=${rspout}
    Run CMP And Assert Failure    ${args}    received error
    File Should Not Exist    ${cert}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    error
    PKIStatus Must Be    ${rsp}    rejection
    PKIStatusInfo failinfo Bit Must Be    ${rsp}    failinfo=badMessageCheck

P10CR 02 - P10CR Without A CSR Should Fail Client Input Validation
    [Documentation]    According to RFC 9483, Section 4.1.4, a p10cr message carries a
    ...                PKCS#10 CertificationRequest. Without a CSR the client cannot build
    ...                the request and MUST reject the invocation locally.
    [Tags]    p10cr    negative    malformed
    ${cn}=    Unique Name    p10cr02
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=p10cr
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    certout=${cert}
    Run CMP And Assert Failure    ${args}    missing PKCS#10 CSR for p10cr
    File Should Not Exist    ${cert}

P10CR 03 - Valid P10CR With CSR And MAC Protection Should Pass
    [Documentation]    According to RFC 9483, Section 4.1.4, a p10cr enrolls from an
    ...                existing PKCS#10 CSR:
    ...                - the PKCS#10 version MUST be 0 (N4-02), the subject public key info
    ...                  MUST be complete (N4-04) and the self-signature for
    ...                  proof-of-possession MUST be present (N4-05);
    ...                - the cp response MUST carry certReqId -1 (N4-01) and no caPubs
    ...                  (N2-03);
    ...                - the request is MAC-protected with sender and senderKID carrying
    ...                  the shared-secret name (N5-02, N5-03);
    ...                - the certConf MUST carry certReqId -1 (erratum 8806), and the CA
    ...                  answers pkiConf.
    ...                The -ref value MUST match the CSR subject CN exactly (the Mock CA
    ...                enforces sender == senderKID).
    [Tags]    p10cr    mac    positive    csr
    ${cn}=    Unique Name    p10cr03
    VAR    ${key}=    ${OUT_DIR}/${cn}.key
    VAR    ${csr}=    ${OUT_DIR}/${cn}.csr
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    VAR    ${certconf}=    ${OUT_DIR}/${cn}.certconf
    VAR    ${pkiconf}=    ${OUT_DIR}/${cn}.pkiconf
    Run    openssl genrsa -out ${key} 2048
    Run    openssl req -new -key ${key} -subj /CN=${cn} -out ${csr}
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=p10cr
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    csr=${csr}
    ...    certout=${cert}
    ...    reqout=${reqout},${certconf}
    ...    rspout=${rspout},${pkiconf}
    Run CMP And Assert OK    ${args}
    File Should Exist    ${cert}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    p10cr
    # N4-02: PKCS#10 version is 0
    ${p10_version}=    Get Asn1 Value As Number    ${req}    body/p10cr/certificationRequestInfo/version
    Should Be Equal As Integers    ${p10_version}    0
    # N4-03: EE subject name carried in the subject field
    ${subject}=    Get Asn1 Value As String    ${req}
    ...    body/p10cr/certificationRequestInfo/subject/rdnSequence/0/0.value    decode=True
    Should Be Equal    ${subject}    ${cn}
    # N4-04: subject public key info complete
    ${spki_set}=    Asn1 Field Is Set    ${req}    body/p10cr/certificationRequestInfo/subjectPublicKeyInfo
    Should Be True    ${spki_set}
    # N4-05: self-signature for proof-of-possession present
    ${sig_set}=    Asn1 Field Is Set    ${req}    body/p10cr/signature
    Should Be True    ${sig_set}
    # N5-02 / N5-03: MAC protection, senderKID carries the shared-secret name
    ${prot_type}=    Get Protection Type From PKIMessage    ${req}
    Should Be Equal    ${prot_type}    mac
    ${sender}=    PKIMessage Sender Name    ${req}
    Should Be Equal    ${sender}    ${cn}
    ${skid}=    Get Asn1 Value As String    ${req}    header.senderKID
    Should Be Equal    ${skid}    ${cn}
    # N4-01: cp response, status accepted, certReqId -1
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    cp
    ${status}=    Get Status From PKIMessage    ${rsp}
    Should Be Equal    ${status}    accepted
    ${req_id}=    Get CertReqId From PKIMessage    ${rsp}
    Should Be Equal As Integers    ${req_id}    -1
    # N2-03: caPubs absent in the cp response
    ${capubs_set}=    Asn1 Field Is Set    ${rsp}    body/cp/caPubs
    Should Not Be True    ${capubs_set}
    # Erratum 8806: the certConf of a p10cr names certReqId -1
    Certificate Confirmation Must Be    ${certconf}    ${pkiconf}    cert_req_id=-1    status=accepted

CR 01 - Valid MAC-Protected CR Should Succeed And Carry The Chain
    [Documentation]    According to RFC 9483, Section 4.1.2, an end entity of a known PKI
    ...                enrolls with cr/cp:
    ...                - the first request/response SHOULD be cr and cp (N2-01);
    ...                - the caPubs field in the cp response MUST be absent (N2-03);
    ...                - the cp response MUST contain the chain of the newly issued
    ...                  certificate in extraCerts (E-03);
    ...                - the request contains exactly one CertReqMsg with certReqId 0.
    [Tags]    cr    mac    positive
    ${cn}=    Unique Name    cr01
    VAR    ${key}=    ${OUT_DIR}/${cn}.key
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    Run    openssl genrsa -out ${key} 2048
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=cr
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    subject=/CN=${cn}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    newkey=${key}
    ...    certout=${cert}
    ...    reqout=${reqout}
    ...    rspout=${rspout}
    Run CMP And Assert OK    ${args}
    File Should Exist    ${cert}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    cr
    ${n}=    ASN1 Sequence Length    ${req}    body/cr
    Should Be Equal As Integers    ${n}    1
    ${req_id}=    Get Asn1 Value As Number    ${req}    body/cr/0/certReq/certReqId
    Should Be Equal As Integers    ${req_id}    0
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    cp
    ${status}=    Get Status From PKIMessage    ${rsp}
    Should Be Equal    ${status}    accepted
    ${prot_type}=    Get Protection Type From PKIMessage    ${req}
    Should Be Equal    ${prot_type}    mac
    # N2-03: no caPubs in the cp response
    ${capubs_set}=    Asn1 Field Is Set    ${rsp}    body/cp/caPubs
    Should Not Be True    ${capubs_set}
    # E-03: chain of the newly issued certificate present in extraCerts
    Validate extraCerts    ${rsp}

KUR 02 - Key Update Request Without Inputs Should Fail
    [Documentation]    A KUR sent without any credentials is malformed and the client MUST
    ...                reject it locally before emitting any request (RFC 9483 Section 4.1.3
    ...                preconditions, Section 3.2 protection required).
    [Tags]    kur    negative
    ${cn}=    Unique Name    kur02
    VAR    ${cert}=    ${OUT_DIR}/${cn}.cert
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=kur
    ...    server=${CMP_URL}
    ...    certout=${cert}
    Run CMP And Assert Failure    ${args}    must give -key or -secret
    File Should Not Exist    ${cert}

RR 02 - Revocation Request Without Inputs Should Fail
    [Documentation]    An RR sent without credentials is malformed and the client MUST
    ...                reject it locally (RFC 9483 Section 4.2, Section 3.2).
    [Tags]    rr    negative
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=rr
    ...    server=${CMP_URL}
    Run CMP And Assert Failure    ${args}    must give -key or -secret

GENM 01 - Get CA Certs Should Return The CA Certificate Sequence
    [Documentation]    According to RFC 9483, Section 4.3.1, a general message requests the
    ...                CA certificates with infoType caCerts and no infoValue (CA-01); the
    ...                genp response carries a sequence of certificates (CA-02) and matches
    ...                the requested OID (SM-03). Section 3.1: sender and senderKID carry the
    ...                shared-secret name.
    [Tags]    genm    mac    positive
    ${tag}=    Unique Name    genm01
    VAR    ${cacertsout}=    ${OUT_DIR}/${tag}.cacerts.pem
    VAR    ${reqout}=    ${OUT_DIR}/${tag}.req
    VAR    ${rspout}=    ${OUT_DIR}/${tag}.rsp
    ${sender_cert}=    Create Sender Certificate    ${tag}
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=genm
    ...    server=${CMP_URL}
    ...    ref=${tag}
    ...    cert=${sender_cert}
    ...    infotype=caCerts
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    cacertsout=${cacertsout}
    ...    reqout=${reqout}
    ...    rspout=${rspout}
    Run CMP And Assert OK    ${args}
    File Should Exist    ${cacertsout}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    genm
    Sender And SenderKID Must Be    ${req}    ${tag}
    ${n}=    ASN1 Sequence Length    ${req}    body/genm
    Should Be Equal As Integers    ${n}    1
    # CA-01: request carries no infoValue
    ${iv_set}=    Asn1 Field Is Set    ${req}    body/genm/0/infoValue
    Should Not Be True    ${iv_set}
    # SM-03: response matches the requested OID
    ${req_oid}=    Get Asn1 Value As String    ${req}    body/genm/0/infoType
    Should Be Equal    ${req_oid}    ${OID_CA_CERTS}
    ${rsp_oid}=    Get Asn1 Value As String    ${rsp}    body/genp/0/infoType
    Should Be Equal    ${rsp_oid}    ${OID_CA_CERTS}
    Validate Get CA Certs    ${rsp}

GENM 02 - Get CertReqTemplate Should Return A Valid Template
    [Documentation]    According to RFC 9483, Section 4.3.3, a general message requests the
    ...                certificate request template with infoType certReqTemplate; the genp
    ...                response carries a CertReqTemplateValues with a valid keySpec
    ...                (RT-01, RT-06) and no subjectPublicKeyInfo (RT-02). Section 3.1: sender
    ...                and senderKID carry the shared-secret name.
    [Tags]    genm    mac    positive
    ${tag}=    Unique Name    genm02
    VAR    ${template}=    ${OUT_DIR}/${tag}.template.cnf
    VAR    ${reqout}=    ${OUT_DIR}/${tag}.req
    VAR    ${rspout}=    ${OUT_DIR}/${tag}.rsp
    ${sender_cert}=    Create Sender Certificate    ${tag}
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=genm
    ...    server=${CMP_URL}
    ...    ref=${tag}
    ...    cert=${sender_cert}
    ...    infotype=certReqTemplate
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    template=${template}
    ...    reqout=${reqout}
    ...    rspout=${rspout}
    Run CMP And Assert OK    ${args}
    File Should Exist    ${template}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    genm
    Sender And SenderKID Must Be    ${req}    ${tag}
    # RT-01: request carries no infoValue
    ${iv_set}=    Asn1 Field Is Set    ${req}    body/genm/0/infoValue
    Should Not Be True    ${iv_set}
    # SM-03 / RT-01: response matches the requested certReqTemplate OID
    ${rsp_oid}=    Get Asn1 Value As String    ${rsp}    body/genp/0/infoType
    Should Be Equal    ${rsp_oid}    ${OID_CERT_REQ_TEMPLATE}
    # The shared keyword still rejects an absent or repeated keySpec, which Section 4.3.3
    # allows. The fix is siemens/cmp-test-suite pull request 100.
    Validate Get Certificate Request Template    ${rsp}    must_be_present=True
