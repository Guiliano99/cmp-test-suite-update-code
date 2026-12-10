# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""On-wire CMP assertion helpers for Robot Framework.

Robot's ``Evaluate`` keyword cannot operate on pyasn1 objects (they are
stringified into multi-line reprs) and Robot's variable resolution does not
support item access on arbitrary Python objects. The keyword functions in this
module therefore perform the pyasn1 operations in Python and return plain
values so that the robot tests can assert with the standard BuiltIn keywords.
All paths follow the ASN1Path notation used by ``resources.asn1utils``.
"""

from typing import Any, Callable

from robot.api.deco import keyword

from resources.asn1utils import get_asn1_value as _typed_get_asn1_value
from resources.asn1utils import get_asn1_value_as_string as _get_asn1_value_as_string

# The path decides which pyasn1 type comes back, so the static return type is too wide to use.
# The underscore names keep Robot from exposing the imported functions as keywords.
_get_asn1_value: Callable[..., Any] = _typed_get_asn1_value

_CERTIFICATE_SUBJECT_CN = "tbsCertificate/subject/rdnSequence/0/0.value"
_CERT_TEMPLATE_SUBJECT_CN = "body/ir/0/certReq/certTemplate/subject/rdnSequence/0/0.value"
_SENDER_CN = "header.sender.directoryName.rdnSequence/0/0.value"
_REV_DETAILS = "body/rr/0/crlEntryDetails"
_CKG_ENVELOPED_DATA = "body/ip/response/0/certifiedKeyPair/privateKey/envelopedData"


@keyword(name="Asn1 Field Is Set")
def asn1_field_is_set(msg, path: str) -> bool:
    """Return True if the value at ``path`` inside a parsed PKIMessage is present."""
    return bool(_get_asn1_value(msg, path).isValue)


@keyword(name="Asn1 Field Is Not Set")
def asn1_field_is_not_set(msg, path: str) -> None:
    """Fail if the value at ``path`` inside a parsed PKIMessage is present."""
    if asn1_field_is_set(msg, path):
        raise AssertionError(f"Field '{path}' was expected to be unset but is set.")


@keyword(name="ASN1 Sequence Length")
def asn1_sequence_length(msg, path: str) -> int:
    """Return the number of entries of the (SEQUENCE OF) value at ``path``."""
    return len(_get_asn1_value(msg, path))


@keyword(name="ASN1 Byte Length")
def asn1_byte_length(msg, path: str) -> int:
    """Return the length in bytes of the OctetString value at ``path``.

    Robot's ``Evaluate`` stringifies bytes (breaking the expression), so the
    length is computed in Python and returned as an integer.
    """
    return len(_get_asn1_value(msg, path))


@keyword(name="PKIMessage Sender Name")
def pkimessage_sender_name(msg, path: str = _SENDER_CN) -> str:
    """Return the (decoded) value of the sender directory name at ``path``."""
    return _get_asn1_value_as_string(msg, path, decode=True)


@keyword(name="CertTemplate Subject CN")
def cert_template_subject_cn(msg, path: str = _CERT_TEMPLATE_SUBJECT_CN) -> str:
    """Return the (decoded) common name of the requested certificate template."""
    return _get_asn1_value_as_string(msg, path, decode=True)


@keyword(name="Certificate Subject CN")
def certificate_subject_cn(cert) -> str:
    """Return the (decoded) common name of a parsed certificate's subject."""
    return _get_asn1_value_as_string(cert, _CERTIFICATE_SUBJECT_CN, decode=True)


@keyword(name="Revocation Reason OIDs")
def revocation_reason_oids(msg, path: str = _REV_DETAILS) -> list:
    """Return the OIDs of all CRL entry details in the (first) RevDetails."""
    return [str(e["extnID"]) for e in _get_asn1_value(msg, path)]


@keyword(name="ASN1 Status String")
def asn1_status_string(msg, path: str) -> str:
    """Return the first free text of the PKIFreeText sequence at ``path``."""
    return _get_asn1_value_as_string(msg, f"{path}/0")


@keyword(name="Certificate SKI Digest")
def certificate_ski_digest(cert_file: str) -> bytes:
    """Return the SubjectKeyIdentifier digest bytes of a certificate file (PEM or DER)."""
    from cryptography import x509

    with open(cert_file, "rb") as f:
        data = f.read()
    if b"BEGIN CERTIFICATE" in data:
        cert = x509.load_pem_x509_certificate(data)
    else:
        cert = x509.load_der_x509_certificate(data)
    ski = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER)
    return ski.value.digest


@keyword(name="Central Gen Recipient Name")
def central_gen_recipient_name(rsp, path: str = _CKG_ENVELOPED_DATA) -> str:
    """Return the name of the first EnvelopedData RecipientInfo (e.g. pwri)."""
    return _get_asn1_value(rsp, path)["recipientInfos"][0].getName()
