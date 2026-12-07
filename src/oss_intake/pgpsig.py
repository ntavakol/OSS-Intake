"""OpenPGP signatures over repository metadata, checked as dnf checks them when repo_gpgcheck is on.

Amazon Linux 2023 signs each repository's repodata/repomd.xml: repodata/repomd.xml.asc is an ASCII-armored, detached
OpenPGP v4 signature over the file's exact bytes (RSA, PKCS#1 v1.5 over SHA-256, a binary document signature) by the
Amazon Linux 2023 key, the one in /etc/pki/rpm-gpg/RPM-GPG-KEY-amazon-linux-2023 (AWS documents its fingerprint under
"Repository metadata signing in AL2023"; every release from 2023.11.20260406 is signed). Only that shape is accepted:
one signature packet, version 4, type 0x00, RSA, SHA-256, with its creation time in the hashed area. Anything else
(another version, algorithm or type, a second packet, an unknown critical subpacket in the signed part, an issuer
that is not the pinned key, an expired signature, a checksum or armor that does not match) is refused before any
cryptography, so a check that could not be made is never reported as verified. The unsigned part is not trusted
for anything: anyone who can change the file can change it, so it cannot cause a refusal either, beyond naming
another issuer.

The key is pinned as its RSA numbers and creation time; together they give its v4 fingerprint (the SHA-1 of the
public-key packet), which is compared with the fingerprint AWS publishes before the key is used. The hash follows
RFC 9580 section 5.2.4: the signed bytes, then the signature's hashed part, then 0x04 0xFF and that part's length.
Without the signatures extra (the cryptography package) everything but the RSA step is still checked, and the result
is "not_checked".
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct
import time
from dataclasses import dataclass

MAX_ARMOR = 64 * 1024  # Amazon's is under 1 KB


@dataclass(frozen=True)
class RsaKey:
    """An OpenPGP v4 RSA public key, by its numbers, and the fingerprint they must give."""

    name: str
    n: int
    e: int
    created: int  # the key packet's creation time (seconds since 1970), part of the fingerprint
    fingerprint: str  # 40 hex digits, as AWS publishes it


# From /etc/pki/rpm-gpg/RPM-GPG-KEY-amazon-linux-2023 in the amazonlinux:2023 image (7 Dec 2026). The fingerprint is
# the one AWS publishes for it, and the DISA STIG for Amazon Linux 2023 (V-273995) gives the same.
AL2023_KEY = RsaKey(
    name="Amazon Linux 2023",
    n=int(
    "d1d0d4fb639107002a0050411d4f727be36bbccd77eda6387787004c6020bd77956d4c327630b8c1417963966f5bcab7"
    "7468b11a6bdd33bab86f9f0b852509527551d7b19120c8921a38d4f0eb8955527c109a05748936ac552c4ad229cb3832"
    "312daf7691279b6868fa18ec860cc811b6edf47694e0ac5a2c3882d7bbdb6b2f514de9ccd2b9dabc7dbb2897a931dd0e"
    "c192762cd05d3b69ffb57fb2d5286300da8e13b938ecf22e073c2849ed1be37dfcdbd8db4fde57ea8781f0ccd81cda74"
    "46edfb6ad40f4c6dfa72a2e8979538deae2eba4e9911a7b32f8a79c1ccfce713a2f12bf56aa4ae480c48ded4b4520364"
    "b3ed8c70e7bdf5ffb70cd9a56d9ccf7d8bdf26d84f7769aabd46a8876b646b31a9adfd0cf4b0c48c057bb3b4627c7299"
    "946cc96ae2c21f20c9d4f9b80da8198456226516901ddf86299f70c8c5d14e00bd87af59407370ceffd3acaf166adf8e"
    "9f9668e8430f51fd88a0cb6afdab058d14da0c20bd3d5509bd8c093ce3c73b101ea7cab144441cc856d7fc8b76ee3a72"
    "cd036363df2441e099888861abf652a9a684b07d77744941574050e044253a73ccb933af00333bdf7ac94c6725236183"
    "07464d7a7227f07c339709125ffa280f79d24b18f2acbb6518218ad5bc02312b51fa0dbee6d808b05f4f1186977aa47c"
    "c82ebdc8364a20c58d6ff08048b76ab548330ea797b8552d480dc602e3e208e9"
        , 16),
    e=65537,
    created=1670516089,  # 2022-12-08
    fingerprint="B21C50FA44A99720EAA72F7FE951904AD832C631",
)


class BadSignature(Exception):
    """The signature is missing, cannot be read, is not one this module accepts, or does not verify."""


def fingerprint(key: RsaKey) -> str:
    """The v4 fingerprint the key's numbers give (RFC 9580 section 5.5.4.2)."""
    body = b"\x04" + struct.pack(">I", key.created) + b"\x01" + _mpi(key.n) + _mpi(key.e)
    return hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body, usedforsecurity=False).hexdigest().upper()


def _mpi(n: int) -> bytes:
    return struct.pack(">H", n.bit_length()) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def dearmor(armored: bytes) -> bytes:
    """The packet bytes of one ASCII-armored signature; nothing but blank lines may stand outside the armor."""
    if len(armored) > MAX_ARMOR:
        raise BadSignature("the signature file is too large to be one")
    try:
        text = armored.decode("ascii")
    except UnicodeDecodeError:
        raise BadSignature("the signature file is not ASCII armor") from None
    lines = [line.rstrip(" \t\r") for line in text.split("\n")]
    begin = [i for i, line in enumerate(lines) if line == "-----BEGIN PGP SIGNATURE-----"]
    end = [i for i, line in enumerate(lines) if line == "-----END PGP SIGNATURE-----"]
    if len(begin) != 1 or len(end) != 1 or end[0] < begin[0]:
        raise BadSignature("the signature file does not hold exactly one armored signature")
    if any(line for i, line in enumerate(lines) if i < begin[0] or i > end[0]):
        raise BadSignature("the signature file holds text outside the armor")
    inner = lines[begin[0] + 1:end[0]]
    if "" not in inner:
        raise BadSignature("the armor has no blank line before its data")
    blank = inner.index("")
    if any(": " not in header for header in inner[:blank]):
        raise BadSignature("the armor has a header line that is not one")
    data = inner[blank + 1:]
    checksum = None
    if data and data[-1].startswith("="):
        checksum = data.pop()
    if not data or any(not line or line.startswith("=") for line in data):
        raise BadSignature("the armor's data cannot be read")
    try:
        packets = base64.b64decode("".join(data), validate=True)
    except (binascii.Error, ValueError):
        raise BadSignature("the armor's data is not base64") from None
    if checksum is not None:
        try:
            want = base64.b64decode(checksum[1:], validate=True)
        except (binascii.Error, ValueError):
            raise BadSignature("the armor's checksum cannot be read") from None
        if len(want) != 3 or int.from_bytes(want, "big") != _crc24(packets):
            raise BadSignature("the armor's checksum does not match its data")
    return packets


def _packet(data: bytes) -> bytes:
    """The body of the one signature packet data holds (old or new packet format, no partial lengths)."""
    if not data or not data[0] & 0x80:
        raise BadSignature("the signature is not an OpenPGP packet")
    first = data[0]
    if first & 0x40:  # new format
        tag = first & 0x3F
        if len(data) < 2:
            raise BadSignature("the signature packet is cut short")
        o = data[1]
        if o < 192:
            length, at = o, 2
        elif o < 224:
            if len(data) < 3:
                raise BadSignature("the signature packet is cut short")
            length, at = ((o - 192) << 8) + data[2] + 192, 3
        elif o == 255:
            if len(data) < 6:
                raise BadSignature("the signature packet is cut short")
            length, at = struct.unpack(">I", data[2:6])[0], 6
        else:
            raise BadSignature("the signature packet has a partial length")
    else:  # old format
        tag, kind = (first >> 2) & 0x0F, first & 0x03
        if kind == 3:
            raise BadSignature("the signature packet has no stated length")
        size = (1, 2, 4)[kind]
        if len(data) < 1 + size:
            raise BadSignature("the signature packet is cut short")
        length, at = int.from_bytes(data[1:1 + size], "big"), 1 + size
    if tag != 2:
        raise BadSignature(f"the file holds an OpenPGP packet of type {tag}, not a signature")
    if at + length != len(data):
        raise BadSignature("the signature file does not hold exactly one signature packet")
    return data[at:]


def _subpackets(area: bytes) -> list[tuple[int, bool, bytes]]:
    """(type, critical, data) of each subpacket in a signature's hashed or unhashed area."""
    out, i = [], 0
    while i < len(area):
        o = area[i]
        if o < 192:
            length, i = o, i + 1
        elif o < 255:
            if i + 1 >= len(area):
                raise BadSignature("a signature subpacket is cut short")
            length, i = ((o - 192) << 8) + area[i + 1] + 192, i + 2
        else:
            if i + 5 > len(area):
                raise BadSignature("a signature subpacket is cut short")
            length, i = struct.unpack(">I", area[i + 1:i + 5])[0], i + 5
        if length < 1 or i + length > len(area):
            raise BadSignature("a signature subpacket is cut short")
        out.append((area[i] & 0x7F, bool(area[i] & 0x80), area[i + 1:i + length]))
        i += length
    return out


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
    except ImportError:
        return None
    return InvalidSignature, hashes, padding, rsa, utils


def verify(data: bytes, armored: bytes, key: RsaKey | None = None, now: float | None = None) -> str:
    """Check armored (a detached signature file) over data with key (the Amazon Linux 2023 key by default):
    "verified", or "not_checked" when the signatures extra is not installed (everything else was checked). Raises
    BadSignature otherwise."""
    key = key or AL2023_KEY
    if fingerprint(key) != key.fingerprint:
        raise BadSignature(f"the bundled {key.name} key does not give its published fingerprint")
    body = _packet(dearmor(armored))
    if len(body) < 6:
        raise BadSignature("the signature packet is cut short")
    version, kind, algo, hash_algo = body[0], body[1], body[2], body[3]
    if version != 4:
        raise BadSignature(f"the signature is version {version}; only version 4 is accepted")
    if kind != 0x00:
        raise BadSignature(f"the signature is of type 0x{kind:02x}, not a signature over a file (0x00)")
    if algo != 1 or hash_algo != 8:
        raise BadSignature(f"the signature uses algorithm {algo} with hash {hash_algo}; only RSA (1) with "
                           "SHA-256 (8) is accepted")
    hashed_len = struct.unpack(">H", body[4:6])[0]
    at = 6 + hashed_len
    if len(body) < at + 2:
        raise BadSignature("the signature packet is cut short")
    hashed = _subpackets(body[6:at])
    unhashed_len = struct.unpack(">H", body[at:at + 2])[0]
    unhashed = _subpackets(body[at + 2:at + 2 + unhashed_len])
    rest = body[at + 2 + unhashed_len:]
    if len(rest) < 4:
        raise BadSignature("the signature packet is cut short")
    left16, bits = rest[:2], struct.unpack(">H", rest[2:4])[0]
    sig = rest[4:]
    # The stated bit count must match the bytes given. A leading zero byte is allowed, as gpg allows it: a signer
    # that writes the raw signature, at the key's full width, does so for about 1 signature in 256.
    if not sig or len(sig) != (bits + 7) // 8:
        raise BadSignature("the signature's number cannot be read")

    created = [d for t, _, d in hashed if t == 2]
    if len(created) != 1 or len(created[0]) != 4:
        raise BadSignature("the signature does not state when it was made")
    for t, critical, d in hashed:
        if t == 3 and len(d) == 4:  # signature expiration time, seconds after creation (0: never)
            expires = struct.unpack(">I", d)[0]
            made = struct.unpack(">I", created[0])[0]
            if expires and made + expires <= (time.time() if now is None else now):
                raise BadSignature("the signature has expired")
        elif t == 33 and (len(d) != 21 or d[0] != 4):
            raise BadSignature("the signature names its issuer in a form this check does not accept")
        elif t == 33 and d[1:].hex().upper() != key.fingerprint:
            raise BadSignature(f"the signature is by key {d[1:].hex().upper()}, not the {key.name} key "
                               f"({key.fingerprint}); if AWS has changed its key, a newer oss-intake will know it")
        elif critical and t not in (2, 3, 16, 33):
            raise BadSignature(f"the signature has a critical subpacket (type {t}) this check does not know")
    for t, _, d in (*hashed, *unhashed):
        if t == 16 and d.hex().upper() != key.fingerprint[-16:]:
            raise BadSignature(f"the signature is by key ID {d.hex().upper()}, not the {key.name} key "
                               f"({key.fingerprint}); if AWS has changed its key, a newer oss-intake will know it")

    signed = body[:at]
    digest = hashlib.sha256(data + signed + b"\x04\xff" + struct.pack(">I", len(signed))).digest()
    if digest[:2] != left16:
        raise BadSignature("the signature does not verify: the file is not the one that was signed")
    if len(sig) > (key.n.bit_length() + 7) // 8:
        raise BadSignature("the signature's number cannot be read: it is wider than the key")
    value = int.from_bytes(sig, "big")
    if value >= key.n:
        raise BadSignature("the signature's number is out of range for the key")
    c = _crypto()
    if c is None:
        return "not_checked"
    invalid_signature, hashes, padding, rsa, utils = c
    public = rsa.RSAPublicNumbers(key.e, key.n).public_key()
    try:
        public.verify(value.to_bytes((key.n.bit_length() + 7) // 8, "big"), digest, padding.PKCS1v15(),
                      utils.Prehashed(hashes.SHA256()))
    except invalid_signature:
        raise BadSignature("the signature does not verify: the file is not the one that was signed") from None
    return "verified"
