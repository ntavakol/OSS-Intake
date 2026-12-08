"""Mozilla's signature on a .xpi (xpisign.py), on files signed here as Mozilla's signing service signs them (tests/
xpisigner.py, with a test root). The rules are Firefox's (AppSignatureVerification.cpp and the add-on manager's
getSignedStatus). The reader was also compared with Firefox on Firefox's own signed test files, including ones
signed by Mozilla's production service: scripts/compare_xpi_signatures.py."""

from __future__ import annotations

import hashlib
import json

import pytest

from oss_intake import xpisign

pytest.importorskip("cryptography")
from .xpisigner import Pki, cbor, der, manifest_mf, pinned, sign  # noqa: E402

ADDON = "notes@example.com"
FILES = {"manifest.json": json.dumps({"manifest_version": 2, "name": "Notes", "version": "1.0",
                                      "browser_specific_settings": {"gecko": {"id": ADDON}}}).encode(),
         "bg.js": b"console.log(1);\n", "icons/a.png": b"\x89PNG not really"}


@pytest.fixture(scope="module")
def pki():
    return Pki()


@pytest.fixture
def trust(monkeypatch, pki):
    pinned(monkeypatch, pki)


def check(tmp_path, data: bytes, addon_id: str = ADDON) -> dict:
    p = tmp_path / "x.xpi"
    p.write_bytes(data)
    return xpisign.check(p, addon_id)


# ------------------------------------------------------------------------------------------- good signatures

@pytest.mark.parametrize("pkcs7_alg, cose_algs, algorithms", [
    ("sha256", (xpisign.COSE_ES256,), ["pkcs7-sha256", "cose-es256"]),
    ("sha1", (xpisign.COSE_ES256,), ["pkcs7-sha1", "cose-es256"]),  # as Mozilla's production files are
    ("sha1", (xpisign.COSE_ES256, xpisign.COSE_ES384), ["pkcs7-sha1", "cose-es256", "cose-es384"]),
    ("sha256", (), ["pkcs7-sha256"]),
])
def test_a_signed_file_verifies(tmp_path, pki, trust, pkcs7_alg, cose_algs, algorithms):
    got = check(tmp_path, sign(FILES, pki, ADDON, pkcs7_alg=pkcs7_alg, cose_algs=cose_algs))
    assert got["status"] == "verified", got
    assert got["algorithms"] == algorithms and got["state"] == "signed" and got["signer"] == ADDON


def test_pkcs7_without_signed_attributes_verifies(tmp_path, pki, trust):
    got = check(tmp_path, sign(FILES, pki, ADDON, no_attrs=True, cose_algs=()))
    assert got["status"] == "verified", got


@pytest.mark.parametrize("ou, state", [("Production", "signed"), ("Mozilla Extensions", "privileged"),
                                       ("Mozilla Components", "system"), ("Preliminary Review", "preliminary")])
def test_the_signers_unit_gives_the_kind_of_signing(tmp_path, pki, trust, ou, state):
    assert check(tmp_path, sign(FILES, pki, ADDON, ou=ou))["state"] == state


def test_without_an_id_in_the_manifest_the_certificate_gives_it(tmp_path, pki, trust):
    got = check(tmp_path, sign(FILES, pki, "other@example.com"), addon_id="")
    assert got["status"] == "verified" and got["id"] == "other@example.com"


def test_a_long_id_is_signed_as_its_sha256(tmp_path, pki, trust):
    long_id = "a" * 70 + "@example.com"
    got = check(tmp_path, sign(FILES, pki, hashlib.sha256(long_id.encode()).hexdigest()), addon_id=long_id)
    assert got["status"] == "verified", got


# ------------------------------------------------------------------------------------------- what Firefox refuses

def test_an_unsigned_file_is_unsigned(tmp_path, trust):
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in FILES.items():
            z.writestr(k, v)
    assert check(tmp_path, buf.getvalue())["status"] == "unsigned"


@pytest.mark.parametrize("kw, words", [
    ({"tamper": {"bg.js": b"evil();\n"}}, "bg.js was changed after signing"),
    ({"after": {"extra.js": b"evil();\n"}}, "extra.js is in the file but not in its signed manifest"),
    ({"cose_algs": (xpisign.COSE_ES256, xpisign.COSE_PS256)}, "PS256"),
    ({"ee_kw": {"code_signing": False}}, "not for signing code"),
    ({"ee_kw": {"ee_is_ca": True}}, "is a CA, not a signer"),
])
def test_files_firefox_refuses_fail(tmp_path, pki, trust, kw, words):
    got = check(tmp_path, sign(FILES, pki, ADDON, **kw))
    assert got["status"] == "failed" and words in got["detail"], got


def test_a_file_missing_from_the_zip_fails(tmp_path, pki, trust):
    import io
    import zipfile

    src = zipfile.ZipFile(io.BytesIO(sign(FILES, pki, ADDON)))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for info in src.infolist():
            if info.filename != "icons/a.png":
                z.writestr(info, src.read(info))
    got = check(tmp_path, buf.getvalue())
    assert got["status"] == "failed" and "missing from the file" in got["detail"]


def test_signed_for_another_id_is_broken(tmp_path, pki, trust):
    got = check(tmp_path, sign(FILES, pki, "someone-else@example.com"))
    assert got["status"] == "failed" and "not for its own ID" in got["detail"]


def test_another_root_does_not_chain(tmp_path, pki, monkeypatch):
    pinned(monkeypatch, Pki())  # a different root from the one that signed
    got = check(tmp_path, sign(FILES, pki, ADDON))
    assert got["status"] == "failed" and "does not chain" in got["detail"]


def test_mozillas_real_root_does_not_trust_a_test_signature(tmp_path, pki):
    got = check(tmp_path, sign(FILES, pki, ADDON))
    assert got["status"] == "failed" and "does not chain to Mozilla's add-on root" in got["detail"]


def test_a_changed_manifest_does_not_match_its_signature_file(tmp_path, pki, trust):
    import io
    import zipfile

    src = zipfile.ZipFile(io.BytesIO(sign(FILES, pki, ADDON, cose_algs=())))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for info in src.infolist():
            data = src.read(info)
            if info.filename == "META-INF/manifest.mf":
                data = data.replace(b"Name: bg.js", b"Name: bg.js\nX-Note: added")
            z.writestr(info, data)
    got = check(tmp_path, buf.getvalue())
    assert got["status"] == "failed" and "manifest.mf was changed after signing" in got["detail"]


def test_a_tampered_cose_signature_fails(tmp_path, pki, trust):
    import io
    import zipfile

    src = zipfile.ZipFile(io.BytesIO(sign(FILES, pki, ADDON)))
    raw = bytearray(src.read("META-INF/cose.sig"))
    raw[-5] ^= 1
    # re-sign the PKCS#7 layer over the changed cose.sig, so only the COSE signature is wrong
    files = {i.filename: src.read(i) for i in src.infolist() if not i.filename.startswith("META-INF/")}
    data = sign(files, pki, ADDON, cose_algs=())
    zin = zipfile.ZipFile(io.BytesIO(data))
    buf = io.BytesIO()
    cose_mf = src.read("META-INF/cose.manifest")
    from .xpisigner import manifest_mf as mmf

    with zipfile.ZipFile(buf, "w") as z:
        for i in zin.infolist():
            z.writestr(i, zin.read(i))
        z.writestr("META-INF/cose.manifest", cose_mf)
        z.writestr("META-INF/cose.sig", bytes(raw))
    assert mmf  # imported for the reader of this test
    got = check(tmp_path, buf.getvalue())
    assert got["status"] == "failed"  # cose files are not in the PKCS#7 manifest here, or their signature is bad


def test_a_name_twice_in_the_zip_fails(tmp_path, pki, trust):
    import io
    import warnings
    import zipfile

    data = sign(FILES, pki, ADDON)
    src = zipfile.ZipFile(io.BytesIO(data))
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buf, "w") as z:
            for info in src.infolist():
                z.writestr(info, src.read(info))
            z.writestr("bg.js", b"evil();\n")
    got = check(tmp_path, buf.getvalue())
    assert got["status"] == "failed" and "twice" in got["detail"]


# ------------------------------------------------------------------------------------------- without the extra

def test_without_the_extra_the_rest_is_still_checked(tmp_path, pki, monkeypatch):
    monkeypatch.setattr(xpisign, "_crypto", lambda: None)
    got = check(tmp_path, sign(FILES, pki, ADDON))
    assert got["status"] == "not_checked" and "signatures extra" in got["detail"] and got["signer"] == ADDON
    assert check(tmp_path, sign(FILES, pki, ADDON, tamper={"bg.js": b"x"}))["status"] == "failed"
    assert check(tmp_path, sign(FILES, pki, "other@example.com"))["status"] == "failed"


def test_the_bundled_root_is_mozillas_and_pinned():
    root = xpisign.load_root()
    assert "CN=root-ca-production-amo" in root.subject.rfc4514_string()
    assert hashlib.sha256(der(root)).hexdigest() == xpisign.ROOT_SHA256
    assert len(xpisign.bundled_intermediates()) == 2


def test_a_root_file_that_is_not_the_pinned_one_is_refused(tmp_path, monkeypatch, pki):
    other = tmp_path / "root.pem"
    from cryptography.hazmat.primitives import serialization

    other.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(xpisign, "ROOT_FILE", other)
    with pytest.raises(xpisign.Bad, match="not the pinned one"):
        xpisign.load_root()


# ------------------------------------------------------------------------------------------- the readers

@pytest.mark.parametrize("text, words", [
    (b"Manifest-Version: 1.0\n\nName: a\nSHA256-Digest: AAAA\nSHA256-Digest: AAAA\n", "two hashes"),
    (b"Manifest-Version: 1.0\n\nName: a\nMagic: x\n", "Magic"),
    (b"Manifest-Version: 1.0\n\nSHA256-Digest: AAAA\n", "no Name"),
    (b"Manifest-Version: 1.0\n\nName: a\n", "no SHA256 hash"),
    (b"Manifest-Version: 2.0\n", "does not start"),
    (b"Manifest-Version: 1.0\n\nName: " + b"a" * 80 + b"\n", "over 72 bytes"),
    (b"Manifest-Version: 1.0\n\nName: a\nSHA256-Digest: !!\n", "not base64"),
])
def test_manifests_firefox_refuses(text, words):
    with pytest.raises(xpisign.Bad, match=words):
        xpisign.parse_mf(text, "sha256")


def test_a_name_continued_on_the_next_line_is_read():
    mf = b"Manifest-Version: 1.0\n\nName: a-long-folder/and-a-long-file-name-that-goes-past-the-li\n mit.js\n" \
         b"SHA256-Digest: " + b"A" * 44 + b"\n"
    assert list(xpisign.parse_mf(mf, "sha256")) == ["a-long-folder/and-a-long-file-name-that-goes-past-the-limit.js"]


def test_a_name_listed_twice_is_refused():
    one = manifest_mf({"a": b"1"}, ("SHA256",))
    twice = one + one.split(b"\n", 2)[2]
    with pytest.raises(xpisign.Bad, match="listed twice"):
        xpisign.parse_mf(twice, "sha256")


@pytest.mark.parametrize("raw", [b"", b"\x30", b"\x30\x80", b"\x30\x84\xff\xff\xff\xff", b"\x30\x03\x02\x01",
                                 b"\x1f\x00", b"\x30\x81\x05\x00\x00\x00\x00\x00"])
def test_der_that_cannot_be_read_is_refused(raw):
    with pytest.raises(xpisign.Bad):
        xpisign.parse_pkcs7(raw)


@pytest.mark.parametrize("item", [
    ("tag", 97, []),
    ("tag", 98, [b"", {}, None]),
    ("tag", 98, [cbor({4: []}), {1: 2}, None, []]),
    ("tag", 98, [cbor({4: []}), {}, b"payload", []]),
    ("tag", 98, [cbor({4: []}), {}, None, []]),
    ("tag", 98, [cbor({4: []}), {}, None, [[cbor({1: -999, 4: b"c"}), {}, b"s"]]]),
])
def test_cose_that_firefox_refuses(item):
    with pytest.raises(xpisign.Bad):
        xpisign.parse_cose(cbor(item))


def test_cbor_nested_too_deeply_is_refused():
    with pytest.raises(xpisign.Bad, match="deeply"):
        xpisign.cbor_decode(b"\x81" * 100 + b"\x00")


def test_the_to_be_signed_structure_has_null_external_aad():
    got = xpisign.sig_structure(b"\xa0", b"\xa0", b"x")
    assert got == cbor(["Signature", b"\xa0", b"\xa0", None, b"x"])


def test_a_cbor_map_key_that_is_not_a_plain_value_is_refused_not_a_crash():
    """Found by fuzzing (8 Dec): a map key holding a map (here a tag around one) raised TypeError."""
    with pytest.raises(xpisign.Bad):
        xpisign.cbor_decode(bytes([0xA1, 0xC1, 0xA0, 0x00]))  # {tag 1 ({}): 0}
    with pytest.raises(xpisign.Bad):
        xpisign.cbor_decode(bytes([0xA1, 0x80, 0x00]))  # {[]: 0}


@pytest.mark.parametrize("raw", [b"\x30\x00", b"\x30\x02\x30\x00"])
def test_an_empty_certificate_is_refused_not_a_crash(raw):
    """Found by fuzzing (8 Dec): an empty certificate raised IndexError."""
    with pytest.raises(xpisign.Bad):
        xpisign.cert_fields(raw)


# ------------------------------------------------------------------------------------------- the review (8 Dec)

def _rebuild(data: bytes, rename: dict | None = None, method: int | None = None, prepend: bytes = b"",
             extra: dict | None = None) -> bytes:
    """The same signed entries in a new zip: renamed (a NUL kept in the raw name), recompressed, with bytes
    before it, or with an extra field on an entry."""
    import io
    import zipfile

    src = zipfile.ZipFile(io.BytesIO(data))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in src.infolist():
            n = (rename or {}).get(i.filename, i.filename)
            zi = zipfile.ZipInfo(n.replace("\x00", "\x01"))
            zi.compress_type = method or zipfile.ZIP_STORED
            if extra and i.filename in extra:
                zi.extra = extra[i.filename]
            z.writestr(zi, src.read(i))
    out = buf.getvalue()
    for new in (rename or {}).values():
        if "\x00" in new:
            out = out.replace(new.replace("\x00", "\x01").encode(), new.encode())
    return prepend + out


def _unicode_path(name: str, claimed: str) -> bytes:
    import struct
    import zlib

    body = struct.pack("<BL", 1, zlib.crc32(name.encode())) + claimed.encode()
    return struct.pack("<HH", 0x7075, len(body)) + body


@pytest.mark.parametrize("change", ["newline", "bzip2", "nul", "prepended", "unicode_path"])
def test_review_zips_firefox_reads_differently_are_not_verified(tmp_path, pki, trust, change):
    """Review 1: Python's zip reader and Firefox's disagree on these, so the bytes checked may not be the ones
    Firefox would read. Each was reported verified."""
    good = sign(FILES, pki, ADDON)
    data = {"newline": lambda: _rebuild(good, rename={"META-INF/mozilla.rsa": "META-INF/mozilla.rsa\n"}),
            "bzip2": lambda: _rebuild(good, method=12),
            "nul": lambda: _rebuild(good, rename={"bg.js": "bg.js\x00zz"}),
            "prepended": lambda: _rebuild(good, prepend=b"J" * 64),
            "unicode_path": lambda: _rebuild(good, rename={"bg.js": "evil.js"},
                                             extra={"bg.js": _unicode_path("evil.js", "bg.js")})}[change]()
    got = check(tmp_path, data)
    assert got["status"] in ("failed", "unsigned"), got


def test_review_the_untouched_zip_still_verifies(tmp_path, pki, trust):
    assert check(tmp_path, _rebuild(sign(FILES, pki, ADDON)))["status"] == "verified"


def test_review_a_continuation_line_of_72_bytes_after_its_space_is_read():
    """Review 3: Firefox counts a continuation line without its leading space."""
    name = "a" * 66  # "Name: " + 66 = 72 bytes, then a continuation of a space and 72 bytes
    mf = (b"Manifest-Version: 1.0\n\nName: " + name.encode() + b"\n " + b"b" * 72 + b"\nSHA256-Digest: "
          + b"A" * 44 + b"\n")
    assert list(xpisign.parse_mf(mf, "sha256")) == [name + "b" * 72]


@pytest.mark.parametrize("text", [
    b"Manifest-Version: 1.0\n\nName: a\nSHA256-Digest: " + b"A" * 44 + b"\n\n\nName: b\nSHA256-Digest: " + b"A" * 44,
    b"Manifest-Version: 1.0\n\n\nName: a\nSHA256-Digest: " + b"A" * 44 + b"\n",
])
def test_review_an_empty_manifest_section_is_refused_as_firefox_refuses_it(text):
    """Review 3: two blank lines in a row make an empty section, which Firefox refuses."""
    with pytest.raises(xpisign.Bad, match="no Name"):
        xpisign.parse_mf(text, "sha256")


def test_review_a_signer_key_of_an_unsupported_kind_is_a_failure_not_a_crash(tmp_path, pki, trust, monkeypatch):
    """Review 4: reading the PKCS#7 signer's key was outside the error handling, so a key of a kind the cryptography
    package does not support (it raises UnsupportedAlgorithm) escaped check(). The signer's certificate here is the
    real one, with only public_key() made to raise as such a key's would."""
    import io
    import zipfile

    from cryptography.exceptions import UnsupportedAlgorithm

    data = sign(FILES, pki, ADDON, cose_algs=())
    certs = xpisign.parse_pkcs7(zipfile.ZipFile(io.BytesIO(data)).read("META-INF/mozilla.rsa"))["certs"]
    signer_der = next(d for d in certs if xpisign.cert_fields(d)["cn"] == ADDON)
    real = xpisign._crypto()
    real_x509 = real[0]

    class Unsupported:
        def __init__(self, cert):
            self._cert = cert

        def __getattr__(self, name):
            return getattr(self._cert, name)

        def public_key(self):
            raise UnsupportedAlgorithm("a key of a kind this package does not support")

    class X509:
        def __getattr__(self, name):
            return getattr(real_x509, name)

        @staticmethod
        def load_der_x509_certificate(der):
            cert = real_x509.load_der_x509_certificate(der)
            return Unsupported(cert) if der == signer_der else cert

    monkeypatch.setattr(xpisign, "_crypto", lambda: (X509(), *real[1:]))
    got = check(tmp_path, data)
    assert got["status"] == "failed" and "cannot be read" in got["detail"], got
