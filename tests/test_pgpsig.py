"""Detached OpenPGP signatures over repository metadata (pgpsig.py): Amazon's real repomd.xml and its signature
(tests/fixtures/real, fetched 7 Dec 2026), then signatures made here (tests/pgpsigner.py) for each case the check
must refuse."""

from __future__ import annotations

import hashlib
import struct

import pytest

from oss_intake import pgpsig

pytest.importorskip("cryptography")
from .conftest import FIX  # noqa: E402
from .pgpsigner import armor, key_of, packet, rsa_key, sign, sub  # noqa: E402

REAL = FIX / "real"
DATA = b'<repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision></repomd>\n'


@pytest.fixture(scope="module")
def private():
    return rsa_key()


@pytest.fixture
def key(private):
    return key_of(private)


def bad(data: bytes, armored: bytes, key, words: str, **kw) -> None:
    with pytest.raises(pgpsig.BadSignature, match=words):
        pgpsig.verify(data, armored, key, **kw)


# ------------------------------------------------------------------------------------------- Amazon's own


def test_the_pinned_key_gives_the_fingerprint_aws_publishes():
    # As printed in AWS's "Repository metadata signing in AL2023" and the DISA STIG for Amazon Linux 2023, V-273995.
    published = "B21C 50FA 44A9 9720 EAA7  2F7F E951 904A D832 C631"
    assert pgpsig.AL2023_KEY.fingerprint == "".join(published.split())
    assert pgpsig.fingerprint(pgpsig.AL2023_KEY) == pgpsig.AL2023_KEY.fingerprint


def test_amazons_real_signature_verifies():
    data = (REAL / "al2023-repomd.xml").read_bytes()
    assert pgpsig.verify(data, (REAL / "al2023-repomd.xml.asc").read_bytes()) == "verified"


def test_amazons_real_signature_fails_on_a_changed_file():
    data = bytearray((REAL / "al2023-repomd.xml").read_bytes())
    data[data.find(b"<size>2575575") + 7] ^= 1  # the updateinfo size
    with pytest.raises(pgpsig.BadSignature, match="does not verify"):
        pgpsig.verify(bytes(data), (REAL / "al2023-repomd.xml.asc").read_bytes())


def test_amazons_real_signature_fails_with_another_key(key):
    data = (REAL / "al2023-repomd.xml").read_bytes()
    bad(data, (REAL / "al2023-repomd.xml.asc").read_bytes(), key, "not the Amazon Linux 2023 key")


def test_a_bundled_key_that_does_not_give_its_fingerprint_is_not_used(private, key):
    wrong = pgpsig.RsaKey(key.name, key.n, key.e, key.created + 1, key.fingerprint)
    bad(DATA, sign(DATA, private), wrong, "does not give its published fingerprint")


# ------------------------------------------------------------------------------------------- signed here


def test_a_good_signature_verifies(private, key):
    assert pgpsig.verify(DATA, sign(DATA, private), key) == "verified"


@pytest.mark.parametrize("variant", [{"old_format": True}, {"checksum": False}, {"unhashed": b""}])
def test_accepted_forms_verify(private, key, variant):
    """An old-format packet, armor without its optional checksum, no issuer key ID outside the hashed area."""
    assert pgpsig.verify(DATA, sign(DATA, private, **variant), key) == "verified"


def test_a_signature_over_other_bytes_fails_in_the_rsa_step(private, key):
    """The quick 16-bit check matches (the forged value is copied in), so only RSA can catch it."""
    armored = sign(DATA, private, signed_data=b"something else")
    packets = pgpsig.dearmor(armored)
    body = bytearray(pgpsig._packet(packets))
    at = 6 + struct.unpack(">H", body[4:6])[0]
    at += 2 + struct.unpack(">H", body[at:at + 2])[0]
    head = bytes(body[:6 + struct.unpack(">H", body[4:6])[0]])
    body[at:at + 2] = hashlib.sha256(DATA + head + b"\x04\xff" + struct.pack(">I", len(head))).digest()[:2]
    bad(DATA, armor(packet(bytes(body))), key, "does not verify")


def test_without_the_extra_everything_else_is_checked(private, key, monkeypatch):
    monkeypatch.setattr(pgpsig, "_crypto", lambda: None)
    assert pgpsig.verify(DATA, sign(DATA, private), key) == "not_checked"
    bad(DATA + b" ", sign(DATA, private), key, "does not verify")  # caught by the 16-bit check, no RSA needed
    bad(DATA, sign(DATA, private, hash_algo=2), key, "only RSA")


@pytest.mark.parametrize("options, words", [
    ({"version": 3}, "version 3"),
    ({"version": 6}, "version 6"),
    ({"kind": 0x01}, "type 0x01"),  # a text signature: line endings would be normalised
    ({"algo": 17}, "only RSA"),  # DSA
    ({"hash_algo": 2}, "only RSA"),  # SHA-1
    ({"hash_algo": 10}, "only RSA"),  # SHA-512
    ({"hashed": sub(33, b"\x04" + b"\x11" * 20)}, "does not state when"),
    ({"issuer_fpr": b"\x11" * 20}, "not the Amazon Linux 2023 key"),
    ({"unhashed": sub(16, b"\x22" * 8)}, "key ID 2222"),
    ({"extra_hashed": sub(3, struct.pack(">I", 10))}, "expired"),
    ({"extra_hashed": sub(99, b"x", critical=True)}, "critical subpacket"),
    ({"extra_hashed": sub(2, struct.pack(">I", 1))}, "does not state when"),  # two creation times
    ({"hashed": sub(33, b"\x05" + b"\x11" * 32) + sub(2, b"\0\0\0\1")}, "form this check does not accept"),
])
def test_signatures_this_check_does_not_accept_fail(private, key, options, words):
    bad(DATA, sign(DATA, private, **options), key, words)


def test_an_unknown_subpacket_that_is_not_critical_is_ignored(private, key):
    assert pgpsig.verify(DATA, sign(DATA, private, extra_hashed=sub(99, b"x")), key) == "verified"


def test_an_expiry_still_in_the_future_is_fine(private, key):
    armored = sign(DATA, private, extra_hashed=sub(3, struct.pack(">I", 10)))
    assert pgpsig.verify(DATA, armored, key, now=1796335634 + 5) == "verified"


@pytest.mark.parametrize("mangle, words", [
    (lambda a: a.replace(b"-----END PGP SIGNATURE-----", b""), "exactly one armored"),
    (lambda a: a + a, "exactly one armored"),
    (lambda a: b"hello\n" + a, "outside the armor"),
    (lambda a: a.replace(b"PgpKms-AwsWrapper v1\n\n", b"PgpKms-AwsWrapper v1\n"), "no blank line"),
    (lambda a: a.replace(b"Version: PgpKms-AwsWrapper v1", b"Version"), "header line"),
    (lambda a: a.replace(b"\n=", b"\n=AAAA\n=", 1), "cannot be read"),
    (lambda a: a.replace(b"Version", "Vérsion".encode()), "not ASCII"),
])
def test_armor_that_cannot_be_read_fails(private, key, mangle, words):
    bad(DATA, mangle(sign(DATA, private)), key, words)


def test_a_wrong_checksum_fails(private, key):
    armored = sign(DATA, private)
    lines = armored.split(b"\n")
    i = next(n for n, line in enumerate(lines) if line.startswith(b"="))
    lines[i] = b"=AAAA" if lines[i] != b"=AAAA" else b"=AAAB"
    bad(DATA, b"\n".join(lines), key, "checksum does not match")


@pytest.mark.parametrize("packets, words", [
    (b"", "cannot be read"),  # empty armor data
    (b"\x00\x01", "not an OpenPGP packet"),
    (packet(b"\x04\x00\x01\x08", tag=6), "type 6, not a signature"),
    (bytes([0xC2, 0xE0]) + b"\x00" * 4, "partial length"),
    (bytes([0x8B]) + b"\x00" * 4, "no stated length"),
    (bytes([0xC2, 10]) + b"\x04", "exactly one signature packet"),
    (packet(b"\x04\x00\x01\x08"), "cut short"),
    (packet(b"\x04\x00\x01\x08\x00\x05\x04"), "cut short"),
])
def test_packets_that_cannot_be_read_fail(key, packets, words):
    bad(DATA, armor(packets), key, words)


def test_two_packets_fail(private, key):
    one = pgpsig.dearmor(sign(DATA, private))
    bad(DATA, armor(one + one), key, "exactly one signature packet")


def test_a_signature_number_out_of_range_fails(private, key):
    body = pgpsig._packet(pgpsig.dearmor(sign(DATA, private)))
    at = 6 + struct.unpack(">H", body[4:6])[0]
    at += 2 + struct.unpack(">H", body[at:at + 2])[0]
    body = body[:at + 2] + struct.pack(">H", 2048) + b"\xff" * 256  # 16-bit check kept; the number is over n
    bad(DATA, armor(packet(body)), key, "out of range")


def test_an_oversized_file_fails(key):
    bad(DATA, b" " * (pgpsig.MAX_ARMOR + 1), key, "too large")


def _long(kind: int, data: bytes, five: bool) -> bytes:
    body = bytes([kind]) + data
    if five:
        return b"\xff" + struct.pack(">I", len(body)) + body
    n = len(body) - 192
    return bytes([(n >> 8) + 192, n & 0xFF]) + body


@pytest.mark.parametrize("five", [False, True])
def test_long_subpacket_lengths_are_read(private, key, five):
    """Two-octet and five-octet subpacket lengths (a non-critical notation-sized subpacket of 300 bytes)."""
    assert pgpsig.verify(DATA, sign(DATA, private, extra_hashed=_long(20, b"n" * 300, five)), key) == "verified"


@pytest.mark.parametrize("area", [b"\xc0", b"\xff\x00\x00", b"\x05\x02\x00", b"\x00"])
def test_subpackets_cut_short_fail(private, key, area):
    bad(DATA, sign(DATA, private, hashed=area), key, "cut short")


# ------------------------------------------------------------------------------------------- the review (7 Dec)


def _leading_zero_signature(private) -> bytes:
    """A signature whose number starts with a zero byte (about 1 in 256), written at the key's full width."""
    for created in range(1796335634, 1796335634 + 5000):
        armored = sign(DATA, private, created=created, full_width=True)
        body = pgpsig._packet(pgpsig.dearmor(armored))
        if body[-256] == 0:
            return armored
    raise AssertionError("no signature starting with a zero byte in 5,000 tries")


def test_review_a_full_width_signature_with_a_leading_zero_verifies(private, key):
    """Review 1: gpg accepts a signature number written at the key's full width with its leading zero byte kept;
    a signer that writes the raw signature does this for about 1 update in 256, which was refused."""
    assert pgpsig.verify(DATA, _leading_zero_signature(private), key) == "verified"


def test_review_a_full_width_signature_without_a_leading_zero_verifies(private, key):
    assert pgpsig.verify(DATA, sign(DATA, private, full_width=True), key) == "verified"


def test_review_a_signature_number_wider_than_the_key_still_fails(private, key):
    body = pgpsig._packet(pgpsig.dearmor(sign(DATA, private, full_width=True)))
    at = 6 + struct.unpack(">H", body[4:6])[0]
    at += 2 + struct.unpack(">H", body[at:at + 2])[0]
    sig = body[at + 4:]
    wider = body[:at + 2] + struct.pack(">H", (len(sig) + 1) * 8) + b"\x00" + sig  # same value, one byte wider
    bad(DATA, armor(packet(wider)), key, "cannot be read")
