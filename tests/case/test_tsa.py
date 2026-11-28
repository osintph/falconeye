"""RFC 3161: build the request, and verify a reply fully before it is kept."""
import hashlib

import pytest
from pyasn1.codec.der import decoder
from pyasn1_modules import rfc3161

from app.case import tsa

# Published on freetsa.org/index_en.php, checked 2026-11-29.
FREETSA_CACERT_SHA256 = "2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438"
FREETSA_TSA_SHA256 = "8bfb0305bb64e2571ca507552ef3245cb1c2fee8728e0ff8689225081ea13467"


def test_vendored_certificates_match_the_published_hashes():
    assert hashlib.sha256(tsa.DEFAULT_CA.read_bytes()).hexdigest() == FREETSA_CACERT_SHA256
    assert hashlib.sha256(tsa.DEFAULT_TSA.read_bytes()).hexdigest() == FREETSA_TSA_SHA256


def test_request_carries_only_the_digest_and_a_nonce():
    digest = hashlib.sha256(b"manifest").digest()
    der, nonce = tsa.build_request(digest, nonce=12345)
    req, _ = decoder.decode(der, asn1Spec=rfc3161.TimeStampReq())
    assert bytes(req["messageImprint"]["hashedMessage"]) == digest
    assert str(req["messageImprint"]["hashAlgorithm"]["algorithm"]) == "2.16.840.1.101.3.4.2.1"
    assert int(req["nonce"]) == 12345 and bool(req["certReq"]) is True
    assert len(der) < 80  # nothing but the hash, the algorithm and the nonce


def test_request_refuses_anything_but_a_sha256_digest():
    with pytest.raises(ValueError):
        tsa.build_request(b"short")


def test_a_real_freetsa_reply_verifies(freetsa):
    info = tsa.verify_response(freetsa["der"], freetsa["digest"], freetsa["nonce"])
    assert info["verified"] is True
    assert info["imprint_sha256"] == freetsa["digest"].hex()
    assert info["gen_time"].startswith("2026-")
    assert "freetsa" in info["tsa_subject"].lower()


def test_wrong_manifest_hash_is_rejected(freetsa):
    with pytest.raises(tsa.TsaError, match="imprint"):
        tsa.verify_response(freetsa["der"], hashlib.sha256(b"other").digest(), freetsa["nonce"])


def test_wrong_nonce_is_rejected(freetsa):
    with pytest.raises(tsa.TsaError, match="nonce"):
        tsa.verify_response(freetsa["der"], freetsa["digest"], freetsa["nonce"] + 1)


def test_tampered_signature_is_rejected(freetsa):
    bad = bytearray(freetsa["der"])
    bad[-5] ^= 0xFF
    with pytest.raises(tsa.TsaError):
        tsa.verify_response(bytes(bad), freetsa["digest"], freetsa["nonce"])


def test_a_token_signed_by_another_certificate_does_not_chain(freetsa):
    """Verifying against a CA that did not issue the TSA certificate must fail."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime as dt
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "not freetsa")])
    now = dt.datetime.now(dt.timezone.utc)
    other_ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
                .sign(key, hashes.SHA256()))
    with pytest.raises(tsa.TsaError, match="chain"):
        tsa.verify_response(freetsa["der"], freetsa["digest"], freetsa["nonce"],
                            ca_pem=other_ca.public_bytes(serialization.Encoding.PEM))


def test_garbage_is_rejected():
    with pytest.raises(tsa.TsaError):
        tsa.verify_response(b"\x30\x03\x02\x01\x02", b"\x00" * 32, None)
