"""RFC 3161 time-stamps for a case manifest hash.

build_request() makes a TimeStampReq for a SHA-256 digest (certReq true, a random
nonce). verify_response() checks a TimeStampResp completely before anything is
returned to the browser:

    1. status is granted (0) or grantedWithMods (1)
    2. the token is CMS SignedData whose content is a TSTInfo
    3. TSTInfo's message imprint is SHA-256 over exactly the manifest hash we sent,
       and its nonce is ours
    4. the signer's messageDigest attribute equals the digest of the TSTInfo
    5. the signature over the signed attributes verifies with the TSA certificate
    6. the TSA certificate was issued by the CA certificate, and was valid at genTime

Both certificates are vendored (app/case/data, FreeTSA's, whose SHA-256 matched
the values published on freetsa.org on 2026-11-29) unless TSA_CA_CERT_PATH and
TSA_CERT_PATH name others. If any step fails the token is rejected and the
caller returns an error and no token. The same check can be run offline with
the openssl commands in the exported VERIFY.txt.

Request format from freetsa.org/index_en.php (read 2026-11-29): an HTTP POST of
the DER request with Content-Type application/timestamp-query; the reply is
application/timestamp-reply.
"""
from __future__ import annotations

import hashlib
import pathlib
import secrets
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_modules import rfc3161, rfc5652

from app import config

DATA = pathlib.Path(__file__).resolve().parent / "data"
DEFAULT_CA = DATA / "freetsa_cacert.pem"
DEFAULT_TSA = DATA / "freetsa_tsa.crt"

OID_SHA256 = univ.ObjectIdentifier("2.16.840.1.101.3.4.2.1")
OID_SIGNED_DATA = univ.ObjectIdentifier("1.2.840.113549.1.7.2")
OID_TSTINFO = univ.ObjectIdentifier("1.2.840.113549.1.9.16.1.4")
OID_CONTENT_TYPE = univ.ObjectIdentifier("1.2.840.113549.1.9.3")
OID_MESSAGE_DIGEST = univ.ObjectIdentifier("1.2.840.113549.1.9.4")
_HASHES = {
    "2.16.840.1.101.3.4.2.1": (hashes.SHA256, "sha256"),
    "2.16.840.1.101.3.4.2.2": (hashes.SHA384, "sha384"),
    "2.16.840.1.101.3.4.2.3": (hashes.SHA512, "sha512"),
    "1.3.14.3.2.26": (hashes.SHA1, "sha1"),
}


class TsaError(Exception):
    """The token is missing, refused or does not verify. The message is shown."""


def cert_paths() -> tuple[pathlib.Path, pathlib.Path]:
    ca = pathlib.Path(config.TSA_CA_CERT_PATH) if config.TSA_CA_CERT_PATH else DEFAULT_CA
    tsa = pathlib.Path(config.TSA_CERT_PATH) if config.TSA_CERT_PATH else DEFAULT_TSA
    return ca, tsa


def build_request(digest: bytes, nonce: int | None = None) -> tuple[bytes, int]:
    if len(digest) != 32:
        raise ValueError("a SHA-256 digest is 32 bytes")
    nonce = nonce if nonce is not None else secrets.randbits(63)
    req = rfc3161.TimeStampReq()
    req["version"] = 1
    mi = req["messageImprint"]
    mi["hashAlgorithm"]["algorithm"] = OID_SHA256
    mi["hashedMessage"] = digest
    req["nonce"] = nonce
    req["certReq"] = True
    return encoder.encode(req), nonce


def _attr(signed_attrs, oid):
    for a in signed_attrs:
        if a["attrType"] == oid:
            return a["attrValues"][0]
    return None


def verify_response(der: bytes, digest: bytes, nonce: int | None,
                    ca_pem: bytes | None = None, tsa_pem: bytes | None = None) -> dict:
    """Verify a TimeStampResp for *digest*. Returns the token details or raises TsaError."""
    try:
        resp, _ = decoder.decode(der, asn1Spec=rfc3161.TimeStampResp())
    except Exception as exc:  # noqa: BLE001
        raise TsaError("The authority's reply is not a time-stamp response.") from exc
    status = int(resp["status"]["status"])
    if status not in (0, 1):
        raise TsaError(f"The authority refused the request (status {status}).")
    token = resp["timeStampToken"]
    if not token.isValue or token["contentType"] != OID_SIGNED_DATA:
        raise TsaError("The reply has no signed time-stamp token.")
    sd, _ = decoder.decode(token["content"], asn1Spec=rfc5652.SignedData())
    eci = sd["encapContentInfo"]
    if eci["eContentType"] != OID_TSTINFO:
        raise TsaError("The token does not carry time-stamp information.")
    tst_der = bytes(eci["eContent"])
    tst, _ = decoder.decode(tst_der, asn1Spec=rfc3161.TSTInfo())

    mi = tst["messageImprint"]
    if mi["hashAlgorithm"]["algorithm"] != OID_SHA256:
        raise TsaError("The token's imprint is not SHA-256.")
    if bytes(mi["hashedMessage"]) != digest:
        raise TsaError("The token's imprint does not match the manifest hash.")
    if nonce is not None and (not tst["nonce"].isValue or int(tst["nonce"]) != nonce):
        raise TsaError("The token's nonce does not match the request.")

    if len(sd["signerInfos"]) != 1:
        raise TsaError("The token does not have exactly one signer.")
    si = sd["signerInfos"][0]
    alg = str(si["digestAlgorithm"]["algorithm"])
    if alg not in _HASHES:
        raise TsaError("The token uses an unsupported digest algorithm.")
    hcls, hname = _HASHES[alg]
    attrs = si["signedAttrs"]
    if not attrs.isValue:
        raise TsaError("The token has no signed attributes.")
    ct = _attr(attrs, OID_CONTENT_TYPE)
    md = _attr(attrs, OID_MESSAGE_DIGEST)
    if ct is None or md is None:
        raise TsaError("The token is missing its content-type or message-digest attribute.")
    ct_oid, _ = decoder.decode(ct, asn1Spec=univ.ObjectIdentifier())
    if ct_oid != OID_TSTINFO:
        raise TsaError("The signed content type is not time-stamp information.")
    md_val, _ = decoder.decode(md, asn1Spec=univ.OctetString())
    if bytes(md_val) != hashlib.new(hname, tst_der).digest():
        raise TsaError("The signed digest does not match the time-stamp information.")

    # The signature covers the DER of the signed attributes as a SET OF, not as
    # the [0] IMPLICIT field they are carried in (RFC 5652 section 5.4).
    signed_bytes = bytearray(encoder.encode(attrs))
    signed_bytes[0] = 0x31
    signature = bytes(si["signature"])

    ca_path, tsa_path = cert_paths()
    ca = x509.load_pem_x509_certificate(ca_pem or ca_path.read_bytes())
    tsa_cert = x509.load_pem_x509_certificate(tsa_pem or tsa_path.read_bytes())
    sid = si["sid"]
    if sid.getName() == "issuerAndSerialNumber":
        if int(sid["issuerAndSerialNumber"]["serialNumber"]) != tsa_cert.serial_number:
            raise TsaError("The token was signed by a different certificate than the "
                           "authority's published one.")
    pub = tsa_cert.public_key()
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, bytes(signed_bytes), ec.ECDSA(hcls()))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, bytes(signed_bytes), padding.PKCS1v15(), hcls())
        else:
            raise TsaError("The authority's key type is not supported.")
    except TsaError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise TsaError("The token's signature does not verify against the authority's "
                       "certificate.") from exc
    try:
        tsa_cert.verify_directly_issued_by(ca)
    except Exception as exc:  # noqa: BLE001
        raise TsaError("The authority's certificate does not chain to its CA certificate.") from exc

    gen = tst["genTime"].asDateTime
    gen = gen if gen.tzinfo else gen.replace(tzinfo=timezone.utc)
    if not (tsa_cert.not_valid_before_utc <= gen <= tsa_cert.not_valid_after_utc):
        raise TsaError("The token was issued outside the certificate's validity period.")

    return {
        "gen_time": gen.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "serial": hex(int(tst["serialNumber"])),
        "policy": str(tst["policy"]),
        "imprint_sha256": bytes(mi["hashedMessage"]).hex(),
        "nonce": str(int(tst["nonce"])) if tst["nonce"].isValue else None,
        "signer_digest": hname,
        "tsa_subject": tsa_cert.subject.rfc4514_string(),
        "ca_subject": ca.subject.rfc4514_string(),
        "verified": True,
    }


def certificates() -> dict:
    ca_path, tsa_path = cert_paths()
    return {"tsa_url": config.TSA_URL, "cacert_pem": ca_path.read_text(encoding="ascii"),
            "tsa_crt_pem": tsa_path.read_text(encoding="ascii"),
            "cacert_name": "cacert.pem", "tsa_crt_name": "tsa.crt"}
