"""Write detached OpenPGP v4 signatures as Amazon Linux 2023 signs repomd.xml (RSA, SHA-256, binary document,
ASCII armor), with a key made here; options make each variant pgpsig must refuse. Tests point
pgpsig.AL2023_KEY at the key (key_of)."""

from __future__ import annotations

import base64
import hashlib
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from oss_intake import pgpsig

CREATED = 1670516089


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def key_of(private, name: str = "Amazon Linux 2023") -> pgpsig.RsaKey:
    nums = private.public_key().public_numbers()
    draft = pgpsig.RsaKey(name, nums.n, nums.e, CREATED, "")
    return pgpsig.RsaKey(name, nums.n, nums.e, CREATED, pgpsig.fingerprint(draft))


def sub(kind: int, data: bytes, critical: bool = False) -> bytes:
    body = bytes([kind | (0x80 if critical else 0)]) + data
    return bytes([len(body)]) + body  # one-octet lengths: every subpacket here is under 192 bytes


def armor(packets: bytes, checksum: bool = True, header: str = "Version: PgpKms-AwsWrapper v1") -> bytes:
    b64 = base64.b64encode(packets).decode()
    lines = ["-----BEGIN PGP SIGNATURE-----", header, "", *[b64[i:i + 64] for i in range(0, len(b64), 64)]]
    if checksum:
        lines.append("=" + base64.b64encode(pgpsig._crc24(packets).to_bytes(3, "big")).decode())
    return ("\n".join([*lines, "-----END PGP SIGNATURE-----"]) + "\n").encode()


def packet(body: bytes, old_format: bool = False, tag: int = 2) -> bytes:
    if old_format:
        return bytes([0x80 | tag << 2 | 1]) + struct.pack(">H", len(body)) + body
    if len(body) < 192:
        return bytes([0xC0 | tag, len(body)]) + body
    n = len(body) - 192
    return bytes([0xC0 | tag, (n >> 8) + 192, n & 0xFF]) + body


def sign(data: bytes, private, *, version: int = 4, kind: int = 0x00, algo: int = 1, hash_algo: int = 8,
         issuer_fpr: bytes | None = None, hashed: bytes | None = None, extra_hashed: bytes = b"",
         unhashed: bytes | None = None, signed_data: bytes | None = None, old_format: bool = False,
         checksum: bool = True, created: int = 1796335634, full_width: bool = False) -> bytes:
    """An armored signature over data (or over signed_data, to make one that does not match data). full_width
    writes the signature number as the signer's raw output, the key's full width with any leading zero bytes kept
    and the bit count stated as the key's size, as gpg accepts; otherwise leading zeros are stripped."""
    fpr = issuer_fpr if issuer_fpr is not None else bytes.fromhex(key_of(private).fingerprint)
    if hashed is None:
        hashed = sub(33, b"\x04" + fpr) + sub(2, struct.pack(">I", created)) + extra_hashed
    head = bytes([version, kind, algo, hash_algo]) + struct.pack(">H", len(hashed)) + hashed
    message = (data if signed_data is None else signed_data) + head + b"\x04\xff" + struct.pack(">I", len(head))
    digest = hashlib.sha256(message).digest()
    sig = private.sign(message, padding.PKCS1v15(), hashes.SHA256())
    value = int.from_bytes(sig, "big")
    unhashed = unhashed if unhashed is not None else sub(16, fpr[-8:])
    body = (head + struct.pack(">H", len(unhashed)) + unhashed + digest[:2]
            + (struct.pack(">H", len(sig) * 8) + sig if full_width
               else struct.pack(">H", value.bit_length()) + value.to_bytes((value.bit_length() + 7) // 8, "big")))
    return armor(packet(body, old_format), checksum)
