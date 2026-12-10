# SPDX-FileCopyrightText: Copyright 2025 Siemens AG  # robocop: off=COM04
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Tests specifically for the lightweight CMP profile, client side.
...                Aligned with the server-side `tests/lwcmp.robot`: the `openssl cmp`
...                client is run against the Mock CA and the PKIMessages captured on the
...                wire (-reqout/-rspout) are checked against the protection rules of
...                RFC 9483 sections 3.5, 4.1.3 and 4.2:
...                - signature-protected key update (kur/kup) and revocation (rr/rp),
...                  with the protection certificate chain in extraCerts;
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
    ...                in the certTemplate and the protection certificate first in extraCerts.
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
    First ExtraCert Must Be    ${req}    ${cert}
    # exactly one CertReqMsg with certReqId 0
    ${n}=    ASN1 Sequence Length    ${req}    body/kur
    Should Be Equal As Integers    ${n}    1
    ${req_id}=    Get Asn1 Value As Number    ${req}    body/kur/0/certReq/certReqId
    Should Be Equal As Integers    ${req_id}    0
    # L-01: the issued certificate contains the NEW public key, not the old one
    ${expected_key}=    Load Private Key From File    ${newkey}    password=${None}
    ${issued}=    Get Cert From PKIMessage    ${rsp}
    Validate Certificate Public Key    ${issued}    ${expected_key}

RR 01 - Valid Signature-Protected Revocation Request Should Succeed
    [Documentation]    According to RFC 9483, Section 4.2, an end entity revokes its
    ...                certificate with an rr/rp exchange:
    ...                - the rr is protected with the certificate to be revoked (R-01);
    ...                - it contains exactly one RevDetails (R-03) identifying the
    ...                  certificate by serialNumber and issuer (R-04);
    ...                - it is signature-protected and carries the protection certificate
    ...                  first in extraCerts (R-06); under signature protection senderKID
    ...                  equals the subject key identifier of the protection certificate
    ...                  (H-08);
    ...                - the reasonCode (2.5.29.21) carries the given reason, keyCompromise
    ...                  (R-05). Erratum 9052: an unknown reason is better omitted than sent.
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
    ...    revreason=1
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
    # R-05: the reasonCode extension holds keyCompromise (DER: ENUMERATED 1)
    ${reasons}=    Revocation Reason OIDs    ${req}
    Should Contain    ${reasons}    ${OID_REVOCATION_REASON}
    ${reason}=    Get Asn1 Value As Bytes    ${req}    body/rr/0/crlEntryDetails/0/extnValue
    Should Be Equal    ${reason.hex()}    0a0101
    # R-01: sender is the subject of the certificate being revoked
    ${sender}=    PKIMessage Sender Name    ${req}
    Should Be Equal    ${sender}    ${cn}
    # R-06: signature protection, protection certificate first in extraCerts
    ${prot_type}=    Get Protection Type From PKIMessage    ${req}
    Should Be Equal    ${prot_type}    sig
    First ExtraCert Must Be    ${req}    ${cert}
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
    ...                with a shared secret MUST be rejected with failInfo wrongIntegrity.
    ...                Section 3.6.2 asks for an error message here. The Mock CA answers with
    ...                a rejecting kup instead, which is accepted too: this test is about the
    ...                client, the body type chosen by the CA belongs to the server tests.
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
    Run CMP And Assert Failure    ${args}    wrongIntegrity
    File Should Not Exist    ${OUT_DIR}/${cn}.kur.cert
    ${rsp}=    Parse PKI Message From File    ${rspout}
    ${rsp_type}=    Get CMP Message Type    ${rsp}
    Should Be True    '${rsp_type}' in ['error', 'kup']
    PKIStatus Must Be    ${rsp}    rejection
    PKIStatusInfo failinfo Bit Must Be    ${rsp}    failinfo=wrongIntegrity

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
    ...    revreason=1
    Run CMP And Assert Failure    ${args}    missing key usage digitalsignature
