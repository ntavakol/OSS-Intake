"""Mozilla's signature on a Firefox extension (.xpi), checked as Firefox checks it before installing one
(security/manager/ssl/AppSignatureVerification.cpp, and getSignedStatus in the add-on manager's XPIInstall.sys.mjs).

A signed .xpi has, in META-INF:
- manifest.mf: every file's name with its SHA-1 and SHA-256, in the JAR manifest format;
- mozilla.sf: the hash of manifest.mf (SHA1-Digest-Manifest, SHA256-Digest-Manifest);
- mozilla.rsa: a PKCS#7 signature over mozilla.sf, with the signer's certificate and its intermediate;
- cose.manifest and cose.sig (most files signed since 2019): the same list of hashes, signed again with ECDSA in a
  COSE_Sign structure (RFC 8152), whose protected headers carry the signer's certificate and the intermediates.

Firefox's default policy, followed here: the PKCS#7 signature must verify (SHA-256 preferred, SHA-1 accepted); a COSE
signature is checked when present and every one of its signatures must verify (ES256, ES384 or ES512: Firefox refuses
PS256); each signature's certificate must chain to Mozilla's add-on root, pinned here by its SHA-256 (certificate
expiry is ignored, as Firefox ignores it); every file in the zip but the signature files must be listed with the
right hash, and every listed file must be there. Then the add-on manager's rules: the signer's common name must be
the add-on's ID (its SHA-256 when the ID is over 64 characters), and its organisational unit says what kind of
signing it was (Mozilla Components: a system add-on; Mozilla Extensions: privileged; one containing "preliminary":
preliminarily reviewed; anything else: signed).

Mozilla's COSE to-be-signed structure differs from RFC 8152 in one place, which matters: its external_aad is CBOR
null, not an empty byte string. ECDSA signatures in COSE are r and s concatenated, not DER.

Without the signatures extra, everything that needs no public-key cryptography is still checked (the structure, the
file hashes, the ID in the certificate), and the result is "not_checked". A check that could not be made is never
reported as verified. The readers here (DER, CBOR and the manifest format) are small and strict, with limits, and
fuzzed (xpi_signature).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import zipfile
from pathlib import Path

from .inputs import InputError

# The root Firefox trusts for add-ons from addons.mozilla.org (security/manager/ssl/addons-public.pem in Firefox's
# source): CN=root-ca-production-amo. Pinned by the SHA-256 of the certificate, which is bundled beside this file.
ROOT_FILE = Path(__file__).parent / "data" / "mozilla-addons-root.pem"
ROOT_SHA256 = "c8a80e9afaef4e219b6fb5d7a71d0f101223bac5001ac28f9b0d43dc59a106db"
# The two intermediates Firefox always offers when building a chain to that root, in case a file's own copy is
# damaged or expired (addons-public-intermediate.pem and addons-public-2018-intermediate.pem; Mozilla bug 1548973).
# Not pinned: anything used from here must still chain to the pinned root.
INTERMEDIATES_FILE = Path(__file__).parent / "data" / "mozilla-addons-intermediates.pem"
MAX_SIG_FILE = 8 * 1000 * 1000  # Firefox's limit on each signature file
MAX_ENTRY = 0xFFFFFFFF  # Firefox's limit on one entry
MAX_ENTRIES = 50_000
MAX_DEPTH = 32  # nesting, in DER and CBOR
MAX_CHAIN = 4  # intermediates tried between a signer and the root

RSA_RE = re.compile(r"/?META-INF/.*\.(RSA|rsa)", re.DOTALL)
SF_RE = re.compile(r"/?META-INF/.*\.(SF|sf)", re.DOTALL)
MF_RE = re.compile(r"/?META-INF/(M|m)(ANIFEST|anifest)\.(MF|mf)")
COSE_MF_RE = re.compile(r"/?META-INF/cose\.manifest")
COSE_SIG_RE = re.compile(r"/?META-INF/cose\.sig")

# DER content bytes of the object identifiers used.
OID_SHA1, OID_SHA256 = bytes.fromhex("2b0e03021a"), bytes.fromhex("608648016503040201")
OID_DATA, OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010701"), bytes.fromhex("2a864886f70d010702")
OID_CONTENT_TYPE, OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010903"), bytes.fromhex("2a864886f70d010904")
OID_CN, OID_OU = bytes.fromhex("550403"), bytes.fromhex("55040b")
COSE_ES256, COSE_ES384, COSE_ES512, COSE_PS256 = -7, -35, -36, -37
STATES = {"signed": "signed by Mozilla", "preliminary": "preliminarily reviewed", "system": "a system add-on",
          "privileged": "signed with Mozilla's own extensions certificate"}


class Bad(Exception):
    """The signature is broken, missing, or not one Firefox accepts."""


class _Unreadable(Bad):
    pass


# ------------------------------------------------------------------------------------------- DER

def _tlv(data: bytes, at: int = 0) -> tuple[int, bytes, int, int]:
    """(tag, content, start of the element, end of the element) of the DER element at data[at]."""
    if at + 2 > len(data):
        raise _Unreadable("a DER element is cut short")
    tag = data[at]
    if tag & 0x1F == 0x1F:
        raise _Unreadable("a DER element has a tag number this reader does not take")
    first = data[at + 1]
    if first < 0x80:
        length, head = first, 2
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or at + 2 + n > len(data):
            raise _Unreadable("a DER element has a length this reader does not take")
        length = int.from_bytes(data[at + 2:at + 2 + n], "big")
        if length < 0x80 or data[at + 2] == 0:
            raise _Unreadable("a DER length is not in its shortest form")
        head = 2 + n
    end = at + head + length
    if end > len(data):
        raise _Unreadable("a DER element runs past its container")
    return tag, data[at + head:end], at, end


def _children(content: bytes) -> list[tuple[int, bytes, bytes]]:
    """(tag, content, the whole element) of each element in a constructed DER element's content."""
    out, at = [], 0
    while at < len(content):
        tag, inner, start, end = _tlv(content, at)
        out.append((tag, inner, content[start:end]))
        at = end
        if len(out) > 10_000:
            raise _Unreadable("a DER element holds too many elements")
    return out


def _first(content: bytes, what: str) -> tuple[int, bytes, bytes]:
    """The first element of content; refused when there is none."""
    items = _children(content)
    if not items:
        raise _Unreadable(f"{what} is empty")
    return items[0]


def _expect(element: tuple[int, bytes, bytes], tag: int, what: str) -> bytes:
    if element[0] != tag:
        raise _Unreadable(f"{what} is not where it should be")
    return element[1]


def name_attributes(name_der: bytes) -> dict[bytes, str]:
    """The attributes of an X.509 Name (the last value of each type), by their OID."""
    out: dict[bytes, str] = {}
    for rdn in _children(_expect(_first(name_der, "an element"), 0x30, "a name")):
        for atv in _children(_expect(rdn, 0x31, "a name's part")):
            parts = _children(_expect(atv, 0x30, "a name's attribute"))
            if len(parts) != 2 or parts[0][0] != 0x06:
                raise _Unreadable("a name's attribute cannot be read")
            out[parts[0][1]] = parts[1][1].decode("utf-8", errors="replace")
    return out


def cert_fields(cert_der: bytes) -> dict:
    """issuer (DER), serial (its content bytes), subject (DER), cn and ou, read from a certificate's tbsCertificate."""
    top = _children(_expect(_first(cert_der, "a certificate"), 0x30, "a certificate"))
    if not top:
        raise _Unreadable("a certificate is empty")
    tbs = _children(_expect(top[0], 0x30, "a certificate's body"))
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0  # the optional version
    if len(tbs) < i + 6:
        raise _Unreadable("a certificate is cut short")
    serial = _expect(tbs[i], 0x02, "a certificate's serial number")
    issuer, subject = tbs[i + 2][2], tbs[i + 4][2]
    names = name_attributes(subject)
    return {"issuer": issuer, "serial": serial, "subject": subject, "cn": names.get(OID_CN, ""),
            "ou": names.get(OID_OU, "")}


def parse_pkcs7(der: bytes) -> dict:
    """From a PKCS#7 SignedData (mozilla.rsa): the certificates and each signer's identity, digest algorithm, signed
    attributes and signature."""
    outer = _children(_expect(_first(der, "an element"), 0x30, "the PKCS#7 signature"))
    if len(outer) != 2 or _expect(outer[0], 0x06, "the PKCS#7 content type") != OID_SIGNED_DATA:
        raise _Unreadable("mozilla.rsa is not a PKCS#7 SignedData")
    holder = _expect(outer[1], 0xA0, "the signed data")
    signed = _children(_expect(_first(holder, "the signed data"), 0x30, "the signed data"))
    certs: list[bytes] = []
    signer_infos = None
    for tag, content, _whole in signed[3:]:
        if tag == 0xA0:
            certs = [c[2] for c in _children(content) if c[0] == 0x30]
        elif tag == 0x31:
            signer_infos = _children(content)
    if signer_infos is None:
        raise _Unreadable("mozilla.rsa has no signer")
    signers = []
    for si in signer_infos:
        parts = _children(_expect(si, 0x30, "a signer"))
        if len(parts) < 5:
            raise _Unreadable("a signer is cut short")
        sid = _children(_expect(parts[1], 0x30, "a signer's identity"))
        if len(sid) != 2:
            raise _Unreadable("a signer is not named by issuer and serial number")
        digest_alg = _expect(_first(_expect(parts[2], 0x30, "a digest algorithm"), "an element"), 0x06, "a digest OID")
        k = 3
        attrs = None
        if parts[k][0] == 0xA0:
            attrs = parts[k]
            k += 1
        if len(parts) < k + 2:
            raise _Unreadable("a signer is cut short")
        signature = _expect(parts[k + 1], 0x04, "a signature")
        signers.append({"issuer": sid[0][2], "serial": _expect(sid[1], 0x02, "a serial number"),
                        "digest": digest_alg, "attrs": attrs, "signature": signature})
    return {"certs": certs, "signers": signers}


def signed_attributes(attrs: tuple[int, bytes, bytes]) -> tuple[bytes, dict[bytes, list[bytes]]]:
    """The DER that is signed (the attributes as a SET) and each attribute's values, by OID."""
    _tag, content, whole = attrs
    head = len(whole) - len(content)
    to_sign = b"\x31" + whole[1:head] + content
    values: dict[bytes, list[bytes]] = {}
    for a in _children(content):
        parts = _children(_expect(a, 0x30, "an attribute"))
        if len(parts) != 2:
            raise _Unreadable("an attribute cannot be read")
        oid = _expect(parts[0], 0x06, "an attribute's type")
        if oid in values:
            raise _Unreadable("an attribute is given twice")
        values[oid] = [v[2] for v in _children(_expect(parts[1], 0x31, "an attribute's values"))]
    return to_sign, values


# ------------------------------------------------------------------------------------------- CBOR

_NULL = object()


def cbor_decode(data: bytes) -> object:
    """One CBOR item (definite lengths only; tags kept as ("tag", n, item)); the whole input must be used."""
    item, at = _cbor(data, 0, 0)
    if at != len(data):
        raise _Unreadable("cose.sig has data after its CBOR item")
    return item


def _cbor_head(data: bytes, at: int) -> tuple[int, int, int]:
    if at >= len(data):
        raise _Unreadable("a CBOR item is cut short")
    major, info = data[at] >> 5, data[at] & 0x1F
    at += 1
    if info < 24:
        return major, info, at
    size = {24: 1, 25: 2, 26: 4, 27: 8}.get(info)
    if size is None or at + size > len(data):
        raise _Unreadable("a CBOR item has a length this reader does not take")
    return major, int.from_bytes(data[at:at + size], "big"), at + size


def _cbor(data: bytes, at: int, depth: int) -> tuple[object, int]:
    if depth > MAX_DEPTH:
        raise _Unreadable("CBOR nested too deeply")
    major, value, at = _cbor_head(data, at)
    if major == 0:
        return value, at
    if major == 1:
        return -1 - value, at
    if major in (2, 3):
        if at + value > len(data):
            raise _Unreadable("a CBOR string runs past the end")
        raw = data[at:at + value]
        return (raw if major == 2 else ("text", raw)), at + value
    if major in (4, 5):
        if value > 10_000:
            raise _Unreadable("a CBOR container is too large")
        if major == 4:
            out = []
            for _ in range(value):
                item, at = _cbor(data, at, depth + 1)
                out.append(item)
            return out, at
        m: dict = {}
        for _ in range(value):
            k, at = _cbor(data, at, depth + 1)
            v, at = _cbor(data, at, depth + 1)
            plain = isinstance(k, (int, bytes)) or (isinstance(k, tuple) and k[0] == "text")
            if not plain or k in m:  # COSE headers use integer keys; a map or a tag as a key is refused
                raise _Unreadable("a CBOR map has an odd or repeated key")
            m[k] = v
        return m, at
    if major == 6:
        item, at = _cbor(data, at, depth + 1)
        return ("tag", value, item), at
    if major == 7 and value == 22:
        return _NULL, at
    raise _Unreadable("a CBOR item of a kind this reader does not take")


def _cbor_len(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise _Unreadable("a CBOR length is too large")


def sig_structure(body_protected: bytes, sign_protected: bytes, payload: bytes) -> bytes:
    """Mozilla's COSE to-be-signed bytes: ["Signature", body_protected, sign_protected, null, payload]."""
    text = b"Signature"
    return (_cbor_len(4, 5) + _cbor_len(3, len(text)) + text + _cbor_len(2, len(body_protected)) + body_protected
            + _cbor_len(2, len(sign_protected)) + sign_protected + b"\xf6" + _cbor_len(2, len(payload)) + payload)


def parse_cose(raw: bytes) -> dict:
    """From cose.sig (a tagged COSE_Sign with a detached payload), as Firefox's cose crate reads it: the body's
    protected header (with the intermediates) and each signature's algorithm, signer certificate, protected header
    and signature."""
    item = cbor_decode(raw)
    if not (isinstance(item, tuple) and item[0] == "tag" and item[1] == 98 and isinstance(item[2], list)):
        raise _Unreadable("cose.sig is not a tagged COSE_Sign")
    body = item[2]
    if len(body) != 4 or not isinstance(body[0], bytes) or body[1] != {} or body[2] is not _NULL:
        raise _Unreadable("cose.sig's COSE_Sign is not the shape Firefox takes")
    head = cbor_decode(body[0])
    if not isinstance(head, dict) or len(head) != 1 or not isinstance(head.get(4), list) \
            or not all(isinstance(c, bytes) for c in head[4]):
        raise _Unreadable("cose.sig's protected header does not list the intermediates")
    if not isinstance(body[3], list) or not body[3]:
        raise _Unreadable("cose.sig has no signature")
    sigs = []
    for s in body[3]:
        if not isinstance(s, list) or len(s) != 3 or not isinstance(s[0], bytes) or s[1] != {} \
                or not isinstance(s[2], bytes):
            raise _Unreadable("a COSE signature is not the shape Firefox takes")
        h = cbor_decode(s[0])
        if not isinstance(h, dict) or len(h) != 2 or not isinstance(h.get(1), int) or isinstance(h.get(1), bool) \
                or not isinstance(h.get(4), bytes):
            raise _Unreadable("a COSE signature's header does not give its algorithm and certificate")
        if h[1] not in (COSE_ES256, COSE_ES384, COSE_ES512, COSE_PS256):
            raise _Unreadable(f"a COSE signature uses algorithm {h[1]}, which Firefox does not take")
        sigs.append({"alg": h[1], "cert": h[4], "protected": s[0], "signature": s[2]})
    return {"body_protected": body[0], "intermediates": head[4], "signatures": sigs}


# ------------------------------------------------------------------------------------------- JAR manifests

class _Lines:
    """Reads a JAR manifest's lines as Firefox's ReadLine does: the text ends at its first NUL (Firefox reads it as
    a C string); a line ends at CR, LF or CRLF; a line that starts with a space continues the one before it, the
    space dropped; each physical line may hold 72 bytes, not counting that space; a joined line 65,535."""

    _EOL = re.compile(rb"[\r\n]")

    def __init__(self, text: bytes) -> None:
        self.text = text.split(b"\0", 1)[0]
        self.at = 0

    def at_end(self) -> bool:
        return self.at >= len(self.text)

    def read(self, continuations: bool = True) -> bytes:
        t, parts, size = self.text, [], 0
        while True:
            m = self._EOL.search(t, self.at)
            eol = m.start() if m else len(t)
            if eol - self.at > 72:
                raise Bad("a line of the manifest is over 72 bytes, which Firefox refuses")
            parts.append(t[self.at:eol])
            size += eol - self.at
            if size > 65535:
                raise Bad("a manifest value is over 65,535 bytes")
            if t[eol:eol + 1] == b"\r":
                eol += 1
            if t[eol:eol + 1] == b"\n":
                eol += 1
            self.at = eol
            if t[eol:eol + 1] != b" ":
                return b"".join(parts)
            if not continuations:
                raise Bad("the manifest's first line continues onto the next, which Firefox refuses")
            self.at += 1


def _attr(line: bytes) -> tuple[str, bytes]:
    if b":" not in line:
        raise Bad("a manifest line has no colon")
    name, value = line.split(b":", 1)
    name = name.rstrip(b" ")
    if not name:
        raise Bad("a manifest line has a colon with no name")
    return name.decode("ascii", errors="replace").lower(), value.lstrip(b" ")


def _b64(value: bytes) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise Bad("a hash in the manifest is not base64") from None


def parse_sf(text: bytes, alg: str) -> bytes:
    """The manifest's hash that mozilla.sf states for alg (sha1 or sha256), from its main section (Firefox's ParseSF:
    the first such line counts)."""
    lines = _Lines(text)
    if lines.read(continuations=False) != b"Signature-Version: 1.0":
        raise Bad("mozilla.sf does not start with Signature-Version: 1.0")
    want = f"{alg}-digest-manifest"
    while line := lines.read():
        name, value = _attr(line)
        if name == want:
            return _b64(value)
    raise Bad(f"mozilla.sf has no {alg.upper()}-Digest-Manifest")


def parse_mf(text: bytes, alg: str) -> dict[str, bytes]:
    """Each file's hash for alg, from a JAR manifest (manifest.mf or cose.manifest), following Firefox's ParseMF:
    every section names one file and gives one hash (so an empty section, from two blank lines in a row, is refused);
    a name given twice, or a Magic attribute, is refused."""
    lines = _Lines(text)
    if lines.read(continuations=False) != b"Manifest-Version: 1.0":
        raise Bad("the manifest does not start with Manifest-Version: 1.0")
    while lines.read():  # the rest of the main section
        pass
    items: dict[str, bytes] = {}
    if lines.at_end():
        return items
    want = f"{alg}-digest"
    name: str | None = None
    digest: bytes | None = None
    while True:
        line = lines.read()
        if not line:  # the end of a section: a blank line, or the end of the text
            if not name:
                raise Bad("a manifest section has no Name (an empty section, which Firefox refuses)")
            if digest is None:
                raise Bad(f"{name} has no {alg.upper()} hash in the manifest")
            if name in items:
                raise Bad(f"{name} is listed twice in the manifest")
            items[name] = digest
            if len(items) > MAX_ENTRIES:
                raise Bad("the manifest lists too many files")
            if lines.at_end():
                return items
            name, digest = None, None
            continue
        key, value = _attr(line)
        if key == want:
            if digest is not None:
                raise Bad("a manifest section gives two hashes")
            digest = _b64(value)
        elif key == "name":
            if name is not None or not value:
                raise Bad("a manifest section has two names, or an empty one")
            name = value.decode("utf-8", errors="surrogateescape")
        elif key == "magic":
            raise Bad("the manifest uses Magic, which Firefox refuses")


# ------------------------------------------------------------------------------------------- the zip

def _name(info: zipfile.ZipInfo) -> str:
    """The entry's name as Firefox sees it: the name's bytes in the central directory, as UTF-8. Python decodes names
    without the UTF-8 flag as cp437, and in filename cuts a name at a NUL and takes a Unicode Path extra field
    (0x7075) in its place, which Firefox does neither of; orig_filename is the name as stored."""
    name = info.orig_filename
    if not info.flag_bits & 0x800:
        name = name.encode("cp437").decode("utf-8", errors="surrogateescape")
    if "\0" in name:
        raise Bad("an entry's name holds a NUL byte, so Firefox and other zip readers see different names")
    return name


def _one(entries: dict[str, zipfile.ZipInfo], pattern: re.Pattern, what: str) -> str | None:
    hits = [n for n in entries if pattern.fullmatch(n)]  # whole names: $ in re also matches before a newline
    if len(hits) > 1:
        raise Bad(f"the file holds more than one {what}")
    return hits[0] if hits else None


def _read_small(z: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    if info.file_size > MAX_SIG_FILE:
        raise Bad(f"{_name(info)} is over 8 MB, which Firefox refuses")
    with z.open(info) as fh:
        data = fh.read(MAX_SIG_FILE + 1)
    if len(data) != info.file_size:
        raise Bad(f"{_name(info)} is not the size the zip says")
    return data


def _check_files(z: zipfile.ZipFile, entries: dict[str, zipfile.ZipInfo], listed: dict[str, bytes], alg: str,
                 ignored: set[str]) -> None:
    """Every file in the zip but the signature files is listed with the right hash, and every listed file is
    there."""
    remaining = dict(listed)
    for name, info in entries.items():
        if name in ignored or name.endswith("/"):
            continue
        if not name:
            raise Bad("the zip has an entry with no name")
        want = remaining.pop(name, None)
        if want is None:
            raise Bad(f"{name} is in the file but not in its signed manifest: added after signing")
        if len(want) != (20 if alg == "sha1" else 32):
            raise Bad(f"the manifest's hash of {name} is not a {alg.upper()} hash")
        if info.file_size > MAX_ENTRY:
            raise Bad(f"{name} is too large for Firefox to check")
        h = hashlib.new(alg)
        size = 0
        with z.open(info) as fh:
            while chunk := fh.read(1 << 20):
                size += len(chunk)
                h.update(chunk)
        if size != info.file_size:
            raise Bad(f"{name} is not the size the zip says")
        if h.digest() != want:
            raise Bad(f"{name} was changed after signing (its hash does not match the signed manifest)")
    if remaining:
        raise Bad(f"{sorted(remaining)[0]} is in the signed manifest but missing from the file")


# ------------------------------------------------------------------------------------------- cryptography

def _crypto():
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    except ImportError:
        return None
    return x509, InvalidSignature, UnsupportedAlgorithm, hashes, ec, padding, rsa, utils


def load_root():
    """Mozilla's add-on root, after checking the bundled file is the pinned one."""
    raw = ROOT_FILE.read_bytes()
    c = _crypto()
    if c is None:
        return None
    x509 = c[0]
    root = x509.load_pem_x509_certificate(raw)
    from cryptography.hazmat.primitives.serialization import Encoding

    if hashlib.sha256(root.public_bytes(Encoding.DER)).hexdigest() != ROOT_SHA256:
        raise Bad("the bundled Mozilla add-on root is not the pinned one")
    return root


def bundled_intermediates() -> list[bytes]:
    """The DER of the intermediates Firefox bundles (from INTERMEDIATES_FILE)."""
    text = INTERMEDIATES_FILE.read_text(encoding="ascii")
    return [base64.b64decode("".join(block.split("-----")[0].split()))
            for block in text.split("-----BEGIN CERTIFICATE-----")[1:]]


def _chain_ok(ee_der: bytes, others: list[bytes], root, c) -> None:
    """The signer's certificate chains to the root through the given intermediates (expiry ignored, as Firefox
    ignores it); it may sign code; each intermediate is a CA."""
    x509, invalid, unsupported, *_ = c
    try:
        ee = x509.load_der_x509_certificate(ee_der)
        pool = [x509.load_der_x509_certificate(d) for d in [*others[:20], *bundled_intermediates()]]
    except (ValueError, unsupported):
        raise Bad("a signing certificate cannot be read") from None
    _usage_ok(ee, c, end_entity=True)
    current, depth = ee, 0
    while depth <= MAX_CHAIN:
        try:
            current.verify_directly_issued_by(root)
            return
        except (ValueError, TypeError, invalid, unsupported):
            pass
        parent = None
        for cand in pool:
            try:
                current.verify_directly_issued_by(cand)
            except (ValueError, TypeError, invalid, unsupported):
                continue
            parent = cand
            break
        if parent is None:
            raise Bad("its certificate does not chain to Mozilla's add-on root")
        _usage_ok(parent, c, end_entity=False)
        current, depth = parent, depth + 1
    raise Bad("its certificate chain is too long")


def _usage_ok(cert, c, end_entity: bool) -> None:
    x509 = c[0]
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        bc = None
    if not end_entity and (bc is None or not bc.ca):
        raise Bad("an intermediate certificate is not a CA")
    if end_entity and bc is not None and bc.ca:
        raise Bad("the signing certificate is a CA, not a signer")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.oid.ExtendedKeyUsageOID.CODE_SIGNING not in eku:
            raise Bad("a certificate in the chain is not for signing code")
    except x509.ExtensionNotFound:
        pass
    if end_entity:
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not ku.digital_signature:
                raise Bad("the signing certificate may not make signatures")
        except x509.ExtensionNotFound:
            pass


def _verify_pkcs7(p7: dict, sf: bytes, root, c) -> tuple[str, bytes]:
    """(the digest algorithm used, the signer's certificate) once the PKCS#7 signature over mozilla.sf verifies."""
    x509, invalid, unsupported, hashes, ec, padding, rsa, utils = c
    order = [(OID_SHA256, "sha256"), (OID_SHA1, "sha1")]
    chosen = next(((s, name) for oid, name in order for s in p7["signers"] if s["digest"] == oid), None)
    if chosen is None:
        raise Bad("mozilla.rsa has no SHA-256 or SHA-1 signer")
    signer, alg = chosen
    cert_der = next((d for d in p7["certs"] if (lambda f: f["issuer"] == signer["issuer"]
                                                and f["serial"] == signer["serial"])(cert_fields(d))), None)
    if cert_der is None:
        raise Bad("mozilla.rsa does not carry its signer's certificate")
    _chain_ok(cert_der, [d for d in p7["certs"] if d != cert_der], root, c)
    digest = hashlib.new(alg, sf).digest()
    hash_alg = hashes.SHA256() if alg == "sha256" else hashes.SHA1()  # noqa: S303 (Firefox accepts SHA-1 here)
    if signer["attrs"] is not None:
        to_sign, values = signed_attributes(signer["attrs"])
        ct, md = values.get(OID_CONTENT_TYPE), values.get(OID_MESSAGE_DIGEST)
        if not ct or len(ct) != 1 or _tlv(ct[0])[1] != OID_DATA:
            raise Bad("mozilla.rsa's signed attributes do not say the content is data")
        if not md or len(md) != 1 or _tlv(md[0])[0] != 0x04 or _tlv(md[0])[1] != digest:
            raise Bad("mozilla.rsa does not sign this mozilla.sf: it was changed after signing")
        message, prehashed = to_sign, False
    else:
        message, prehashed = digest, True
    try:
        key = x509.load_der_x509_certificate(cert_der).public_key()
    except (ValueError, unsupported):
        raise Bad("the PKCS#7 signing certificate's key cannot be read") from None
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signer["signature"], message, padding.PKCS1v15(),
                       utils.Prehashed(hash_alg) if prehashed else hash_alg)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signer["signature"], message, ec.ECDSA(utils.Prehashed(hash_alg) if prehashed else hash_alg))
        else:
            raise Bad("mozilla.rsa is signed with a kind of key Firefox does not take")
    except invalid:
        raise Bad("the PKCS#7 signature does not verify: the file was changed after signing") from None
    except (ValueError, TypeError, unsupported) as exc:
        raise Bad(f"the PKCS#7 signature could not be checked ({type(exc).__name__})") from None
    return alg, cert_der


def _verify_cose(cose: dict, payload: bytes, root, c) -> bytes:
    """The (last) signer's certificate once every COSE signature over cose.manifest verifies."""
    x509, invalid, unsupported, hashes, ec, padding, rsa, utils = c
    cert_der = b""
    for s in cose["signatures"]:
        if s["alg"] == COSE_PS256:
            raise Bad("its COSE signature uses PS256, which Firefox does not accept")
        hash_alg = {COSE_ES256: hashes.SHA256(), COSE_ES384: hashes.SHA384(), COSE_ES512: hashes.SHA512()}[s["alg"]]
        try:
            key = x509.load_der_x509_certificate(s["cert"]).public_key()
        except (ValueError, unsupported):
            raise Bad("a COSE signing certificate cannot be read") from None
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise Bad("a COSE ECDSA signature comes with a key of another kind")
        size = (key.curve.key_size + 7) // 8
        if len(s["signature"]) != 2 * size:
            raise Bad("a COSE signature is not the size its key gives")
        der_sig = utils.encode_dss_signature(int.from_bytes(s["signature"][:size], "big"),
                                             int.from_bytes(s["signature"][size:], "big"))
        try:
            key.verify(der_sig, sig_structure(cose["body_protected"], s["protected"], payload), ec.ECDSA(hash_alg))
        except invalid:
            raise Bad("a COSE signature does not verify: the file was changed after signing") from None
        _chain_ok(s["cert"], cose["intermediates"], root, c)
        cert_der = s["cert"]
    return cert_der


# ------------------------------------------------------------------------------------------- the whole check

def expected_cn(addon_id: str) -> str:
    return hashlib.sha256(addon_id.encode()).hexdigest() if len(addon_id) > 64 else addon_id


def state_of(ou: str) -> str:
    """Firefox's signed state from the signer's organisational unit."""
    if ou == "Mozilla Components":
        return "system"
    if ou == "Mozilla Extensions":
        return "privileged"
    return "preliminary" if re.search("preliminary", ou, re.IGNORECASE) else "signed"


def check(xpi: Path, addon_id: str = "") -> dict:
    """Mozilla's signature on xpi, as Firefox checks it. addon_id: the ID its manifest gives ("" when it gives none:
    Firefox then takes the ID from the certificate). Returns status (verified, failed, unsigned or not_checked),
    detail, id (the ID that applies), signer (common name), ou, state (signed, preliminary, system or privileged,
    when verified), and algorithms (pkcs7-sha1 or pkcs7-sha256, and cose-es256 and so on)."""
    out: dict = {"status": "failed", "detail": "", "id": addon_id, "signer": "", "ou": "", "state": "",
                 "algorithms": []}
    try:
        with zipfile.ZipFile(xpi) as z:
            infos = z.infolist()
            if len(infos) > MAX_ENTRIES:
                raise Bad("the file holds too many entries")
            # Python finds a zip after other data and shifts its offsets to match; Firefox reads the offsets as they
            # are. Either way, the entries read here might not be the ones Firefox reads.
            with open(xpi, "rb") as fh:
                start = fh.read(4)
            if start != b"PK\x03\x04" or (infos and min(i.header_offset for i in infos) != 0):
                raise Bad("the file has data before its first zip entry, which Firefox does not read as this does")
            entries: dict[str, zipfile.ZipInfo] = {}
            for info in infos:
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise Bad(f"{_name(info)} is compressed in a way Firefox cannot read (method {info.compress_type})")
                name = _name(info)
                if name in entries:
                    raise Bad(f"{name} is in the zip twice, so which copy is read is not certain")
                entries[name] = info
            rsa_name = _one(entries, RSA_RE, "PKCS#7 signature (.rsa)")
            if rsa_name is None:
                out.update(status="unsigned", detail="it is not signed (no META-INF/mozilla.rsa); release Firefox "
                                                     "does not install it")
                return out
            sf_name = _one(entries, SF_RE, "signature file (.sf)")
            mf_name = _one(entries, MF_RE, "manifest (manifest.mf)")
            if sf_name is None or mf_name is None:
                raise Bad("its signature files are incomplete (mozilla.sf or manifest.mf is missing)")
            p7 = parse_pkcs7(_read_small(z, entries[rsa_name]))
            sf = _read_small(z, entries[sf_name])
            mf = _read_small(z, entries[mf_name])
            c = _crypto()
            root = load_root() if c else None
            if c is not None:
                alg, cert_der = _verify_pkcs7(p7, sf, root, c)
            else:  # structure only: the signer's certificate, and the strongest digest it offers
                alg = "sha256" if any(s["digest"] == OID_SHA256 for s in p7["signers"]) else "sha1"
                want = next((s for s in p7["signers"] if s["digest"] == (OID_SHA256 if alg == "sha256" else OID_SHA1)),
                            None)
                cert_der = next((d for d in p7["certs"] if want and cert_fields(d)["issuer"] == want["issuer"]
                                 and cert_fields(d)["serial"] == want["serial"]), b"")
                if not cert_der:
                    raise Bad("mozilla.rsa does not carry its signer's certificate")
            if hashlib.new(alg, mf).digest() != parse_sf(sf, alg):
                raise Bad("manifest.mf was changed after signing (its hash does not match mozilla.sf)")
            ignored = {rsa_name, sf_name, mf_name}
            _check_files(z, entries, parse_mf(mf, alg), alg, ignored)
            out["algorithms"].append(f"pkcs7-{alg}")
            cose_name = _one(entries, COSE_SIG_RE, "COSE signature")
            if cose_name is not None:
                cose_mf_name = _one(entries, COSE_MF_RE, "COSE manifest")
                if cose_mf_name is None:
                    raise Bad("it has a COSE signature but no cose.manifest")
                cose = parse_cose(_read_small(z, entries[cose_name]))
                cose_mf = _read_small(z, entries[cose_mf_name])
                if c is not None:
                    cert_der = _verify_cose(cose, cose_mf, root, c) or cert_der
                elif any(s["alg"] == COSE_PS256 for s in cose["signatures"]):
                    raise Bad("its COSE signature uses PS256, which Firefox does not accept")
                else:
                    cert_der = cose["signatures"][-1]["cert"]
                _check_files(z, entries, parse_mf(cose_mf, "sha256"), "sha256", ignored | {cose_name, cose_mf_name})
                out["algorithms"] += [{COSE_ES256: "cose-es256", COSE_ES384: "cose-es384",
                                       COSE_ES512: "cose-es512"}.get(s["alg"], "cose") for s in cose["signatures"]]
    except _Unreadable as exc:
        out["detail"] = f"its signature cannot be read: {exc}"
        return out
    except Bad as exc:
        out["detail"] = str(exc)
        return out
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, NotImplementedError, RuntimeError,
            ValueError) as exc:
        out["detail"] = f"the file could not be read to check its signature ({type(exc).__name__})"
        return out
    try:
        fields = cert_fields(cert_der)
    except _Unreadable as exc:
        out["detail"] = f"its signing certificate cannot be read: {exc}"
        return out
    out["signer"], out["ou"] = fields["cn"][:300], fields["ou"][:200]
    if addon_id:
        if expected_cn(addon_id) != fields["cn"]:
            out["detail"] = (f"it is signed for {fields['cn'][:200] or 'no ID'}, not for its own ID ({addon_id}); "
                             "Firefox treats this as a broken signature")
            return out
    else:
        out["id"] = fields["cn"][:300]
    out["state"] = state_of(fields["ou"])
    if c is None:
        from .openvsx import INSTALL_SIGNATURES

        out["status"] = "not_checked"
        out["detail"] = ("its files match the signed manifests and the certificate names it, but checking the "
                         f"signatures themselves needs the signatures extra: {INSTALL_SIGNATURES}")
        return out
    out["status"] = "verified"
    out["detail"] = f"{STATES[out['state']]} ({', '.join(out['algorithms'])})"
    return out


def check_or_error(xpi: Path, addon_id: str = "") -> dict:
    """check(), with a file that cannot be opened at all reported as a failed check rather than raised."""
    try:
        return check(xpi, addon_id)
    except InputError as exc:
        return {"status": "failed", "detail": str(exc), "id": addon_id, "signer": "", "ou": "", "state": "",
                "algorithms": []}
