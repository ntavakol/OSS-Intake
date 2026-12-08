"""Sign .xpi files as Mozilla's signing service (autograph) does, with a test root: META-INF/manifest.mf (SHA-1 and
SHA-256 of every file), mozilla.sf, mozilla.rsa (PKCS#7 over mozilla.sf: SHA-256 from the cryptography package's
own builder, SHA-1 built here, as Mozilla's production files use) and cose.manifest with cose.sig (COSE_Sign,
ES256 or ES384; the to-be-signed structure with external_aad null, as Firefox's cose crate makes it). Tests point
xpisign at the test root (pinned()) instead of Mozilla's."""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from oss_intake import xpisign

NOW = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def _name(cn: str, ou: str = "") -> x509.Name:
    parts = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Signing")]
    if ou:
        parts.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    return x509.Name([*parts, x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject: x509.Name, key, issuer: x509.Name, issuer_key, ca: bool, code_signing: bool = True,
          ee_is_ca: bool = False):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW - datetime.timedelta(days=1))
         .not_valid_after(NOW + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=ca or ee_is_ca, path_length=None), critical=True))
    # Restricted to code signing, or (code_signing=False) to something else: with no usage extension at all, a
    # certificate may be used for anything, in Firefox's certificate library as here.
    b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING if code_signing
                                               else ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    if not ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                          crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
    return b.sign(issuer_key, hashes.SHA256())


class Pki:
    """A test root, an intermediate, and signers made on demand (RSA for PKCS#7, P-256 or P-384 for COSE)."""

    def __init__(self) -> None:
        self.root_key = ec.generate_private_key(ec.SECP384R1())
        self.root = _cert(_name("test add-ons root"), self.root_key, _name("test add-ons root"), self.root_key, True)
        self.int_key = ec.generate_private_key(ec.SECP384R1())
        self.intermediate = _cert(_name("test signing ca"), self.int_key, self.root.subject, self.root_key, True)
        self.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec_key = ec.generate_private_key(ec.SECP256R1())
        self.ec384_key = ec.generate_private_key(ec.SECP384R1())

    def signer(self, key, cn: str, ou: str = "Production", **kw):
        return _cert(_name(cn, ou), key, self.intermediate.subject, self.int_key, False, **kw)


def der(c) -> bytes:
    return c.public_bytes(serialization.Encoding.DER)


def pinned(monkeypatch, pki: Pki) -> None:
    """Make xpisign trust pki's root instead of Mozilla's, with no bundled intermediates."""
    monkeypatch.setattr(xpisign, "load_root", lambda: pki.root)
    monkeypatch.setattr(xpisign, "bundled_intermediates", lambda: [])


# ------------------------------------------------------------------------------------------- DER for SHA-1 PKCS#7

def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    size = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + n.to_bytes(size, "big") + content


def _oid(hex_content: str) -> bytes:
    return _der(0x06, bytes.fromhex(hex_content))


def pkcs7_sha1(sf: bytes, cert, key, extra_certs=()) -> bytes:
    """A detached PKCS#7 SignedData over sf, SHA-1 with RSA and signed attributes, as Mozilla's production files."""
    sha1 = _der(0x30, _oid("2b0e03021a") + b"\x05\x00")
    attrs = (_der(0x30, _oid("2a864886f70d010903") + _der(0x31, _oid("2a864886f70d010701")))
             + _der(0x30, _oid("2a864886f70d010904") + _der(0x31, _der(0x04, hashlib.sha1(sf).digest()))))  # noqa: S324
    signature = key.sign(_der(0x31, attrs), padding.PKCS1v15(), hashes.SHA1())  # noqa: S303
    tbs = cert.tbs_certificate_bytes
    # issuer and serial from the certificate itself
    serial = cert.serial_number.to_bytes((cert.serial_number.bit_length() + 8) // 8, "big")
    sid = _der(0x30, cert.issuer.public_bytes() + _der(0x02, serial))
    assert tbs  # the certificate is complete
    signer = _der(0x30, _der(0x02, b"\x01") + sid + sha1 + _der(0xA0, attrs)
                  + _der(0x30, _oid("2a864886f70d010105") + b"\x05\x00") + _der(0x04, signature))
    certs = _der(0xA0, b"".join(der(c) for c in (cert, *extra_certs)))
    signed = _der(0x30, _der(0x02, b"\x01") + _der(0x31, sha1) + _der(0x30, _oid("2a864886f70d010701")) + certs
                  + _der(0x31, signer))
    return _der(0x30, _oid("2a864886f70d010702") + _der(0xA0, signed))


# ------------------------------------------------------------------------------------------- CBOR for COSE

def cbor(item) -> bytes:
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
        raise ValueError(n)
    if item is None:
        return b"\xf6"
    if isinstance(item, int):
        return head(0, item) if item >= 0 else head(1, -1 - item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, str):
        return head(3, len(item.encode())) + item.encode()
    if isinstance(item, list):
        return head(4, len(item)) + b"".join(cbor(i) for i in item)
    if isinstance(item, dict):
        return head(5, len(item)) + b"".join(cbor(k) + cbor(v) for k, v in item.items())
    if isinstance(item, tuple) and item[0] == "tag":
        return head(6, item[1]) + cbor(item[2])
    raise TypeError(item)


def cose_sign(payload: bytes, signers: list[tuple[int, object, object]], intermediates: list[bytes]) -> bytes:
    """cose.sig: one signature per (algorithm, key, certificate)."""
    body_protected = cbor({4: intermediates})
    sigs = []
    for alg, key, cert in signers:
        protected = cbor({1: alg, 4: der(cert)})
        to_sign = xpisign.sig_structure(body_protected, protected, payload)
        if alg == xpisign.COSE_PS256:
            raw = b"\x00" * 256
        else:
            h = hashes.SHA256() if alg == xpisign.COSE_ES256 else hashes.SHA384()
            r, s = utils.decode_dss_signature(key.sign(to_sign, ec.ECDSA(h)))
            size = (key.curve.key_size + 7) // 8
            raw = r.to_bytes(size, "big") + s.to_bytes(size, "big")
        sigs.append([protected, {}, raw])
    return cbor(("tag", 98, [body_protected, {}, None, sigs]))


# ------------------------------------------------------------------------------------------- the .xpi

def manifest_mf(files: dict[str, bytes], algs=("SHA1", "SHA256")) -> bytes:
    out = ["Manifest-Version: 1.0", ""]
    for name, data in files.items():
        out.append(f"Name: {name}")
        out.append(f"Digest-Algorithms: {' '.join(algs)}")
        for a in algs:
            out.append(f"{a}-Digest: {base64.b64encode(hashlib.new(a.lower(), data).digest()).decode()}")
        out.append("")
    return "\n".join(out).encode() + b"\n"


def sign(files: dict[str, bytes], pki: Pki, cn: str, *, ou: str = "Production", pkcs7_alg: str = "sha256",
         cose_algs=(xpisign.COSE_ES256,), no_attrs: bool = False, tamper: dict | None = None,
         after: dict | None = None, ee_kw: dict | None = None) -> bytes:
    """A signed .xpi of files. tamper: names whose content changes after signing; after: files added after signing.
    ee_kw: extra arguments for the signer's certificate (code_signing, ee_is_ca)."""
    ee_kw = ee_kw or {}
    meta: dict[str, bytes] = {}
    if cose_algs:
        cose_mf = manifest_mf(files, ("SHA256",))
        signers = []
        for alg in cose_algs:
            key = pki.ec384_key if alg == xpisign.COSE_ES384 else pki.ec_key
            signers.append((alg, key, pki.signer(key, cn, ou, **ee_kw)))
        meta["META-INF/cose.manifest"] = cose_mf
        meta["META-INF/cose.sig"] = cose_sign(cose_mf, signers, [der(pki.intermediate)])
    mf = manifest_mf({**files, **meta})
    sf = (b"Signature-Version: 1.0\nSHA1-Digest-Manifest: " + base64.b64encode(hashlib.sha1(mf).digest())  # noqa: S324
          + b"\nSHA256-Digest-Manifest: " + base64.b64encode(hashlib.sha256(mf).digest()) + b"\n\n")
    rsa_cert = pki.signer(pki.rsa_key, cn, ou, **ee_kw)
    if pkcs7_alg == "sha1":
        p7 = pkcs7_sha1(sf, rsa_cert, pki.rsa_key, [pki.intermediate])
    else:
        opts = [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary,
                pkcs7.PKCS7Options.NoAttributes if no_attrs else pkcs7.PKCS7Options.NoCapabilities]
        p7 = (pkcs7.PKCS7SignatureBuilder().set_data(sf).add_signer(rsa_cert, pki.rsa_key, hashes.SHA256())
              .add_certificate(pki.intermediate).sign(serialization.Encoding.DER, opts))
    out = {**files, **(tamper or {}), **meta, "META-INF/manifest.mf": mf, "META-INF/mozilla.sf": sf,
           "META-INF/mozilla.rsa": p7, **(after or {})}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in out.items():
            z.writestr(name, data)
    return buf.getvalue()
