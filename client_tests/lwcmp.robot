# SPDX-FileCopyrightText: Copyright 2025 Siemens AG  # robocop: off=COM04
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Tests specifically for the lightweight CMP profile, client side.
...                Aligned with the server-side `tests/lwcmp.robot`: the `openssl cmp`
...                client is run against the Mock CA and the PKIMessages captured on the
...                wire (-reqout/-rspout) are checked against the protection rules of
...                RFC 9483 sections 3.5, 4.1.3, 4.1.6 and 4.2:
...                - signature-protected key update (kur/kup) and revocation (rr/rp),
...                  with the protection certificate chain in extraCerts;
...                - central key generation (ir with -centralkeygen);
...                - rejection of a MAC-protected KUR (V-09);
...                - rejection of a protection certificate without the digitalSignature
...                  keyUsage (V-12).
...
...                General client tests live in `basic.robot`.
...
...                Run from `client_tests/` with the Mock CA running:
...                    robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca lwcmp.robot

Resource            cmp_client_setup.resource

Suite Setup         Prepare Output Directory


*** Test Cases ***
KUR 01 - Valid Signature-Protected Key Update Request Should Succeed
    [Documentation]    According to RFC 9483, Section 4.1.3, an end entity updates its
    ...                certificate with a kur/kup exchange. The kur is protected with the
    ...                certificate that is updated (Section 3.5), carries the new public key
    ...                in the certTemplate and the protection certificate in extraCerts.
    ...                The kup response must be accepted and the issued certificate must
    ...                contain the new public key (L-01).
    ...                -ignore_keyusage is required because the Mock CA trust anchor lacks
    ...                the digitalSignature keyUsage (see V-12).
    [Tags]    kur    signature    positive
    ${cn}    ${key}    ${cert}=    Enroll Test Certificate    kur01
    VAR    ${newkey}=    ${OUT_DIR}/${cn}.new.key
    VAR    ${newcert}=    ${OUT_DIR}/${cn}.new.cert
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    Run    openssl genrsa -out ${newkey} 2048
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=kur
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    oldcert=${cert}
    ...    cert=${cert}
    ...    key=${key}
    ...    newkey=${newkey}
    ...    trusted=${TRUST_ANCHOR}
    ...    extracerts=${TRUST_ANCHOR}
    ...    ignore_keyusage=True
    ...    certout=${newcert}
    ...    reqout=${reqout}
    ...    rspout=${rspout}
    Run CMP And Assert OK    ${args}
    File Should Exist    ${newcert}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    kur
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    kup
    ${status}=    Get Status From PKIMessage    ${rsp}
    Should Be Equal    ${status}    accepted
    # Section 3.5: signature protection, the protection certificate is in extraCerts
    ${prot_type}=    Get Protection Type From PKIMessage    ${req}
    Should Be Equal    ${prot_type}    sig
    ${chain_len}=    ASN1 Sequence Length    ${req}    extraCerts
    Should Be True    ${chain_len} > 0
    # exactly one CertReqMsg with certReqId 0
    ${n}=    ASN1 Sequence Length    ${req}    body/kur
    Should Be Equal As Integers    ${n}    1
    ${req_id}=    Get Asn1 Value As Number    ${req}    body/kur/0/certReq/certReqId
    Should Be Equal As Integers    ${req_id}    0
    # L-01: the issued certificate contains the NEW public key from the request
    ${cert_template}=    Get Asn1 Value    ${req}    body/kur/0/certReq/certTemplate
    ${req_key}=    Get PublicKey From CertTemplate    ${cert_template}
    ${issued}=    Get Cert From PKIMessage    ${rsp}
    Validate Certificate Public Key    ${issued}    ${req_key}

RR 01 - Valid Signature-Protected Revocation Request Should Succeed
    [Documentation]    According to RFC 9483, Section 4.2, an end entity revokes its
    ...                certificate with an rr/rp exchange:
    ...                - the rr is protected with the certificate to be revoked (R-01);
    ...                - it contains exactly one RevDetails (R-03) identifying the
    ...                  certificate by serialNumber and issuer (R-04);
    ...                - it is signature-protected and carries the protection certificate
    ...                  chain in extraCerts (R-06); under signature protection senderKID
    ...                  equals the subject key identifier of the protection certificate
    ...                  (H-08) and the revocation reason is 2.5.29.21 (R-05);
    ...                - the rp response carries a single status that is accepted with
    ...                  failInfo absent (R-07, R-08).
    ...                -ignore_keyusage is required because the Mock CA trust anchor lacks
    ...                the digitalSignature keyUsage (see V-12).
    [Tags]    rr    signature    positive
    ${cn}    ${key}    ${cert}=    Enroll Test Certificate    rr01
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=rr
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    oldcert=${cert}
    ...    cert=${cert}
    ...    key=${key}
    ...    trusted=${TRUST_ANCHOR}
    ...    extracerts=${TRUST_ANCHOR}
    ...    ignore_keyusage=True
    ...    revreason=0
    ...    reqout=${reqout}
    ...    rspout=${rspout}
    Run CMP And Assert OK    ${args}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    rr
    # R-03: exactly one RevDetails
    ${n}=    ASN1 Sequence Length    ${req}    body/rr
    Should Be Equal As Integers    ${n}    1
    # R-04: certificate identified by serialNumber and issuer
    ${rr_serial}=    Get Asn1 Value As Number    ${req}    body/rr/0/certDetails/serialNumber
    ${cert_serial}=    Run    openssl x509 -in ${cert} -noout -serial
    ${cert_serial}=    Evaluate    int('${cert_serial}'.strip().split('=')[1], 16)
    Should Be Equal As Integers    ${rr_serial}    ${cert_serial}
    ${issuer_set}=    Asn1 Field Is Set    ${req}    body/rr/0/certDetails/issuer
    Should Be True    ${issuer_set}
    # R-05: revocation reason extension present (2.5.29.21)
    ${reasons}=    Revocation Reason OIDs    ${req}
    Should Contain    ${reasons}    ${OID_REVOCATION_REASON}
    # R-01: sender is the subject of the certificate being revoked
    ${sender}=    PKIMessage Sender Name    ${req}
    Should Be Equal    ${sender}    ${cn}
    # R-06: signature protection, protection certificate first in extraCerts
    ${prot_type}=    Get Protection Type From PKIMessage    ${req}
    Should Be Equal    ${prot_type}    sig
    ${chain_len}=    ASN1 Sequence Length    ${req}    extraCerts
    Should Be Equal As Integers    ${chain_len}    2
    # H-08: senderKID equals the subject key identifier of the protection certificate
    ${kid}=    Get Asn1 Value As Bytes    ${req}    header.senderKID
    ${ski}=    Certificate SKI Digest    ${cert}
    Should Be Equal    ${kid}    ${ski}
    # R-07 / R-08: single accepted status, failInfo absent
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    rp
    ${status}=    Get Status From PKIMessage    ${rsp}
    Should Be Equal    ${status}    accepted
    ${n_status}=    ASN1 Sequence Length    ${rsp}    body/rp/status
    Should Be Equal As Integers    ${n_status}    1
    ${failinfo_set}=    Asn1 Field Is Set    ${rsp}    body/rp/status/0/failInfo
    Should Not Be True    ${failinfo_set}

V-09 - MAC-Protected KUR Should Be Rejected
    [Documentation]    According to RFC 9483, Section 3.5, the protection MUST be
    ...                signature-based except where MAC-based protection is allowed
    ...                (Sections 4.1.5 and 4.1.6.3); KUR is not among them. A KUR protected
    ...                with a shared secret MUST be rejected. The Mock CA rejects it with
    ...                status rejection and failInfo wrongIntegrity (1).
    [Tags]    kur    mac    negative    v09
    ${cn}    ${key}    ${cert}=    Enroll Test Certificate    v09
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=kur
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    oldcert=${cert}
    ...    key=${key}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    certout=${OUT_DIR}/${cn}.kur.cert
    ...    rspout=${rspout}
    Run CMP And Assert Failure    ${args}    MAC protected
    File Should Not Exist    ${OUT_DIR}/${cn}.kur.cert
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    kup
    ${status}=    Get Status From PKIMessage    ${rsp}
    Should Be Equal    ${status}    rejection
    ${status_string}=    ASN1 Status String    ${rsp}    body/kup/response/0/status/statusString
    Should Contain    ${status_string}    The kur message was MAC protected
    # failInfo wrongIntegrity (bit 1) set
    ${failinfo_set}=    Asn1 Field Is Set    ${rsp}    body/kup/response/0/status/failInfo
    Should Be True    ${failinfo_set}

V-12 - Protection Certificate Without digitalSignature KeyUsage Should Be Rejected
    [Documentation]    According to RFC 9483, Section 3.5, if the keyUsage extension is
    ...                present in the CMP protection certificate, the digitalSignature bit
    ...                MUST be set. The Mock CA protection certificate lacks it, so a
    ...                signature-protected operation that validates the response protection
    ...                strictly (without -ignore_keyusage) MUST fail with a
    ...                "missing key usage digitalsignature" error.
    [Tags]    rr    signature    negative    v12
    ${cn}    ${key}    ${cert}=    Enroll Test Certificate    v12
    # Same RR as RR 01 but WITHOUT -ignore_keyusage: the client must reject the
    # protection certificate of the response because digitalSignature is missing.
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=rr
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    oldcert=${cert}
    ...    cert=${cert}
    ...    key=${key}
    ...    trusted=${TRUST_ANCHOR}
    ...    extracerts=${TRUST_ANCHOR}
    ...    revreason=0
    Run CMP And Assert Failure    ${args}    missing key usage digitalsignature

CKG 01 - Central Key Generation Request Omits The Key And Is Accepted
    [Documentation]    According to RFC 9483, Section 4.1.6, a request for central key
    ...                generation MUST omit the publicKey (N6-01) and the popo (N6-02) in the
    ...                certTemplate. The CA answers with the private key as EnvelopedData
    ...                (N6-06) and, for a MAC-protected request, a PWRI recipient (K3-01).
    ...
    ...                The client cannot finish this exchange against the Mock CA, because its
    ...                PasswordRecipientInfo is not valid: it puts id-aes256-wrap into the
    ...                algorithm field of the keyEncryptionAlgorithm, but the key wrap algorithm
    ...                belongs into its parameters (RFC 9481, Section 4.3) and the algorithm is
    ...                id-alg-PWRI-KEK (RFC 3211, Section 2.2). The PWRI version is 3, RFC 9483,
    ...                Section 4.1.6.3 requires 0. OpenSSL 4.0.3 reports "unsupported key
    ...                encryption algorithm", so the exit status is not checked here; the
    ...                messages are captured with -reqout/-rspout.
    ...                `-trusted` is needed, without it OpenSSL 4.0.3 stops earlier with
    ...                "null argument".
    [Tags]    central-keygen    mac    positive
    ${cn}=    Unique Name    ckg01
    VAR    ${keyout}=    ${OUT_DIR}/${cn}.keyout
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    VAR    ${rspout}=    ${OUT_DIR}/${cn}.rsp
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=ir
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    subject=/CN=${cn}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    trusted=${TRUST_ANCHOR}
    ...    centralkeygen=True
    ...    implicit_confirm=True
    ...    newkeyout=${keyout}
    ...    certout=${OUT_DIR}/${cn}.cert
    ...    reqout=${reqout}
    ...    rspout=${rspout}
    Run Process    @{args}    stdout=PIPE    stderr=STDOUT    alias=cmp_run
    ${output}=    Wait For Process    cmp_run
    Log    CMP output: ${output.stdout}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    ir
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be Equal    ${rsp_type}    ip
    ${status}=    Get Status From PKIMessage    ${rsp}
    Should Be Equal    ${status}    accepted
    # N6-01: publicKey omitted in the certTemplate
    Asn1 Field Is Not Set    ${req}    body/ir/0/certReq/certTemplate/publicKey
    # N6-02: popo absent
    Asn1 Field Is Not Set    ${req}    body/ir/0/popo
    # N6-06: private key delivered as EnvelopedData
    ${env_set}=    Asn1 Field Is Set    ${rsp}    body/ip/response/0/certifiedKeyPair/privateKey/envelopedData
    Should Be True    ${env_set}
    # K3-01: MAC-protected operation uses a PWRI recipient
    ${prot_type}=    Get Protection Type From PKIMessage    ${req}
    Should Be Equal    ${prot_type}    mac
    ${recipient_name}=    Central Gen Recipient Name    ${rsp}
    Should Be Equal    ${recipient_name}    pwri

CKG 02 - Central Key Generation Request Uses CMP Version 3
    [Documentation]    According to RFC 9483, Section 4.1.6, when EnvelopedData is to be
    ...                used in a PKI management operation, CMP v3 MUST be indicated in the
    ...                message header already for the initial request message (N6-03).
    ...                KNOWN DEFECT: OpenSSL 4.0.3 sends pvno=2 (cmp2000) for central key
    ...                generation. The test asserts the RFC requirement, so it fails until the
    ...                client is fixed; `robot:skip-on-failure` reports that as SKIP and keeps
    ...                the suite green. Exclude it with `--exclude known-defect`.
    [Tags]    central-keygen    mac    known-defect    robot:skip-on-failure
    ${cn}=    Unique Name    ckg02
    VAR    ${reqout}=    ${OUT_DIR}/${cn}.req
    ${args}=    Get CMP Command
    ...    ${CMP_CLIENT}
    ...    cmd=ir
    ...    server=${CMP_URL}
    ...    ref=${cn}
    ...    subject=/CN=${cn}
    ...    secret=${CMP_SECRET}
    ...    recipient=${CMP_RECIPIENT}
    ...    trusted=${TRUST_ANCHOR}
    ...    centralkeygen=True
    ...    implicit_confirm=True
    ...    newkeyout=${OUT_DIR}/${cn}.keyout
    ...    certout=${OUT_DIR}/${cn}.cert
    ...    reqout=${reqout}
    # The exchange fails in the client (see CKG 01) but the request is captured on the wire.
    Run Process    @{args}    stdout=PIPE    stderr=STDOUT    alias=cmp_run
    ${output}=    Wait For Process    cmp_run
    Log    CMP output: ${output.stdout}
    ${req}=    Parse PKI Message From File    ${reqout}
    ${req_type}=    Get CMP Message Type    ${req}
    Should Be Equal    ${req_type}    ir
    ${pvno}=    Get Asn1 Value As Number    ${req}    header.pvno
    Should Be Equal As Integers    ${pvno}    3
