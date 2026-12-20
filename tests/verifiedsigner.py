"""Write _metadata/verified_contents.json as the Chrome Web Store does: the tree hash of each file, in a payload signed
with RSA PKCS#1 v1.5 over SHA-256. The keys are made by the tests and stand in for the store's. The tree hash here is
written apart from extverify's, level by level from a whole file, so one mistake does not hide in both."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def root_hash(data: bytes, block: int = 4096) -> bytes:
    level = [hashlib.sha256(data[i:i + block]).digest() for i in range(0, max(len(data), 1), block)]
    while len(level) > 1:
        joined = b"".join(level)
        level = [hashlib.sha256(joined[i:i + block]).digest() for i in range(0, len(joined), block)]
    return level[0]


def payload(files: dict[str, bytes], item_id: str, version: str, block: int = 4096, **changes) -> dict:
    return {"content_hashes": [{"block_size": block, "digest": "sha256", "format": "treehash",
                                "hash_block_size": block,
                                "files": [{"path": name, "root_hash": b64url(root_hash(data, block))}
                                          for name, data in files.items()]}],
            "item_id": item_id, "item_version": version, "protocol_version": 1, **changes}


def sign_payload(body: bytes, key, kid: str = "webstore") -> list:
    protected, text = b64url(b'{"alg":"RS256"}'), b64url(body)
    signature = key.sign(f"{protected}.{text}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return [{"description": "treehash per file", "signed_content": {
        "payload": text,
        "signatures": [{"header": {"kid": "publisher"}, "protected": protected, "signature": b64url(b"\x00" * 256)},
                       {"header": {"kid": kid}, "protected": protected, "signature": b64url(signature)}]}}]


def write_metadata(folder: Path, document: object) -> Path:
    p = folder / "_metadata" / "verified_contents.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(document), encoding="utf-8")
    return p


def sign_folder(folder: Path, key, item_id: str, version: str, **changes) -> Path:
    """Sign every file now in folder, as the store lists them."""
    files = {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*"))
             if p.is_file() and p.relative_to(folder).parts[0] != "_metadata"}
    body = json.dumps(payload(files, item_id, version, **changes)).encode("utf-8")
    return write_metadata(folder, sign_payload(body, key))
