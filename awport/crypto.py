"""Cryptographic lease signing (awseal Ed25519) + forward-secret encrypted streams (awport/v1).

Wire protocol ``awport/v1`` for AitherNet / untrusted hops:
1. Mutual ephemeral X25519 ECDH + Ed25519 (``awseal``) signatures over the full transcript.
2. Bidirectional HKDF-SHA256 256-bit keys (distinct ``c2s`` and ``s2c`` keys).
3. Length-prefixed AES-256-GCM frames with monotonic 96-bit sequence nonces (replay/reorder immune).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Set, Tuple

import awseal
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = "awport/v1"
_MAX_HANDSHAKE_BYTES = 16384
_MAX_FRAME_BYTES = 65536
_AAD_C2S = b"awport:v1:c2s"
_AAD_S2C = b"awport:v1:s2c"
_KEYGEN_LOCK = threading.Lock()


class AuthError(Exception):
    """Raised when Ed25519 identity verification or peer pinning fails."""


class CryptoError(Exception):
    """Raised when AES-256-GCM decryption, framing, or handshake fails."""


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def default_key_path() -> Optional[Path]:
    raw = (os.getenv("AWPORT_KEY_PATH") or os.getenv("AWSEAL_KEY_PATH") or "").strip()
    return Path(raw) if raw else None


def ensure_seal_key(key_path: Optional[Path] = None) -> str:
    """Ensure an Ed25519 awseal key exists and return its hex public key."""
    kp = key_path or default_key_path()
    try:
        return awseal.public_key_hex(path=kp)
    except Exception:
        with _KEYGEN_LOCK:
            try:
                return awseal.public_key_hex(path=kp)
            except Exception:
                if kp is not None:
                    kp.parent.mkdir(parents=True, exist_ok=True)
                    awseal.keygen(kp)
                    return awseal.public_key_hex(path=kp)
                awseal.keygen()
                return awseal.public_key_hex()


def _load_priv(key_path: Optional[Path] = None):
    kp = key_path or default_key_path()
    ensure_seal_key(kp)
    return awseal.load_private_key(kp) if kp is not None else awseal.load_private_key()


def sign_lease(payload: Dict[str, Any], *, key_path: Optional[Path] = None) -> Dict[str, Any]:
    """Sign a port-lease payload with the node's awseal Ed25519 private key."""
    priv = _load_priv(key_path)
    pub_hex = awseal.public_key_hex(priv)
    body = {k: v for k, v in payload.items() if k not in ("signature", "sha256", "pubkey")}
    raw = canonical_bytes(body)
    digest = hashlib.sha256(raw).hexdigest()
    sig = priv.sign(raw).hex()
    out = dict(body)
    out["pubkey"] = pub_hex
    out["sha256"] = digest
    out["signature"] = sig
    return out


def verify_lease(lease_doc: Dict[str, Any], *, expect_key: str = "") -> Dict[str, Any]:
    """Verify an awport signed lease; reports content_ok, signature_ok, key_match separately."""
    if not isinstance(lease_doc, dict):
        return {
            "ok": False,
            "content_ok": False,
            "signature_ok": False,
            "key_match": False,
            "pubkey": "",
            "sha256": "",
        }
    claimed_sha = str(lease_doc.get("sha256") or "")
    pubkey_hex = str(lease_doc.get("pubkey") or "")
    sig_hex = str(lease_doc.get("signature") or "")
    body = {k: v for k, v in lease_doc.items() if k not in ("signature", "sha256", "pubkey")}
    raw = canonical_bytes(body)
    actual_sha = hashlib.sha256(raw).hexdigest()
    content_ok = bool(claimed_sha and hmac.compare_digest(actual_sha, claimed_sha))
    exp = expect_key.strip().lower()
    key_match = (not exp) or hmac.compare_digest(pubkey_hex.lower(), exp)
    signature_ok = False
    if pubkey_hex and sig_hex:
        try:
            pub = awseal.load_public_key(pubkey_hex)
            pub.verify(bytes.fromhex(sig_hex), raw)
            signature_ok = True
        except (InvalidSignature, ValueError, Exception):
            signature_ok = False
    return {
        "ok": bool(content_ok and signature_ok and key_match),
        "content_ok": content_ok,
        "signature_ok": signature_ok,
        "key_match": key_match,
        "pubkey": pubkey_hex,
        "sha256": actual_sha,
    }


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf.extend(chunk)
    return bytes(buf)


def _send_packet(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_packet(sock: socket.socket, max_len: int) -> bytes:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    if length > max_len:
        raise CryptoError(f"packet too large: {length} > {max_len}")
    if length == 0:
        return b""
    return _recv_exact(sock, length)


def _derive_session_keys(shared_secret: bytes, salt: bytes) -> Tuple[bytes, bytes]:
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        info=b"awport:v1:session-keys",
    ).derive(shared_secret)
    return material[:32], material[32:64]


def _nonce_for(seq: int) -> bytes:
    if seq < 0 or seq >= (1 << 64):
        raise CryptoError("AES-GCM sequence nonce exhausted")
    return struct.pack("!IQ", 0, seq)


def _parse_x25519_and_nonce(
    x25519_hex: str, nonce_hex: str, role_label: str
) -> Tuple[X25519PublicKey, bytes]:
    """Validate and decode peer X25519 public key (32 bytes) and handshake nonce (>=16 bytes)."""
    try:
        raw_x = bytes.fromhex(x25519_hex)
        raw_n = bytes.fromhex(nonce_hex)
    except ValueError as exc:
        raise CryptoError(f"invalid {role_label} handshake hex encoding") from exc
    if len(raw_x) != 32:
        raise CryptoError(f"invalid {role_label} X25519 public key length: {len(raw_x)}")
    if len(raw_n) < 16:
        raise CryptoError(f"invalid {role_label} handshake nonce length: {len(raw_n)}")
    try:
        peer_x = X25519PublicKey.from_public_bytes(raw_x)
    except ValueError as exc:
        raise CryptoError(f"invalid {role_label} X25519 public key") from exc
    return peer_x, raw_n


class EncryptedStream:
    """AES-256-GCM authenticated byte stream over a TCP socket."""

    def __init__(
        self,
        sock: socket.socket,
        send_key: bytes,
        recv_key: bytes,
        *,
        send_aad: bytes,
        recv_aad: bytes,
        peer_pubkey: str,
    ) -> None:
        self.sock = sock
        self._send_aead = AESGCM(send_key)
        self._recv_aead = AESGCM(recv_key)
        self._send_aad = send_aad
        self._recv_aad = recv_aad
        self._send_seq = 0
        self._recv_seq = 0
        self.peer_pubkey = peer_pubkey

    def send_chunk(self, data: bytes) -> None:
        if not data:
            return
        mv = memoryview(data)
        offset = 0
        # Reserve space for 16-byte GCM tag
        max_pt = _MAX_FRAME_BYTES - 16
        while offset < len(mv):
            piece = bytes(mv[offset : offset + max_pt])
            nonce = _nonce_for(self._send_seq)
            self._send_seq += 1
            ct = self._send_aead.encrypt(nonce, piece, self._send_aad)
            _send_packet(self.sock, ct)
            offset += len(piece)

    def send_eof(self) -> None:
        nonce = _nonce_for(self._send_seq)
        self._send_seq += 1
        ct = self._send_aead.encrypt(nonce, b"", self._send_aad)
        _send_packet(self.sock, ct)

    def recv_chunk(self) -> bytes:
        try:
            ct = _recv_packet(self.sock, _MAX_FRAME_BYTES)
        except EOFError:
            return b""
        if not ct:
            return b""
        nonce = _nonce_for(self._recv_seq)
        self._recv_seq += 1
        try:
            return self._recv_aead.decrypt(nonce, ct, self._recv_aad)
        except InvalidTag as exc:
            raise CryptoError("AES-256-GCM authentication tag failed (tampered frame)") from exc


def client_handshake(
    sock: socket.socket,
    *,
    key_path: Optional[Path] = None,
    expect_peer: str = "",
    target_hint: str = "",
) -> EncryptedStream:
    """Perform mutual X25519 + awseal Ed25519 handshake as client."""
    priv = _load_priv(key_path)
    pub_hex = awseal.public_key_hex(priv)
    eph_priv = X25519PrivateKey.generate()
    eph_pub_hex = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    client_nonce = secrets.token_hex(16)

    c_body = {
        "proto": PROTOCOL_VERSION,
        "role": "client",
        "pubkey": pub_hex,
        "x25519": eph_pub_hex,
        "nonce": client_nonce,
        "target": target_hint,
    }
    c_raw = canonical_bytes(c_body)
    c_msg = dict(c_body)
    c_msg["sig"] = priv.sign(c_raw).hex()
    _send_packet(sock, canonical_bytes(c_msg))

    raw_srv = _recv_packet(sock, _MAX_HANDSHAKE_BYTES)
    try:
        s_msg = json.loads(raw_srv.decode("utf-8"))
    except Exception as exc:
        raise CryptoError("invalid server handshake JSON") from exc
    if not isinstance(s_msg, dict):
        raise CryptoError("invalid server handshake object")

    if s_msg.get("error"):
        raise AuthError(f"relay rejected handshake: {s_msg['error']}")
    if s_msg.get("proto") != PROTOCOL_VERSION or s_msg.get("role") != "server":
        raise CryptoError("unsupported server handshake protocol or role")

    srv_pub = str(s_msg.get("pubkey") or "")
    srv_sig = str(s_msg.get("sig") or "")
    srv_x25519 = str(s_msg.get("x25519") or "")
    srv_nonce = str(s_msg.get("nonce") or "")
    exp = expect_peer.strip().lower()
    if exp and not hmac.compare_digest(srv_pub.lower(), exp):
        raise AuthError(f"server pubkey mismatch: got {srv_pub[:12]}, expected {expect_peer[:12]}")

    s_body = {
        "proto": PROTOCOL_VERSION,
        "role": "server",
        "pubkey": srv_pub,
        "x25519": srv_x25519,
        "nonce": srv_nonce,
        "client_hash": hashlib.sha256(c_raw).hexdigest(),
    }
    try:
        awseal.load_public_key(srv_pub).verify(bytes.fromhex(srv_sig), canonical_bytes(s_body))
    except Exception as exc:
        raise AuthError("server Ed25519 handshake signature invalid") from exc

    srv_x_key, srv_nonce_bytes = _parse_x25519_and_nonce(srv_x25519, srv_nonce, "server")
    try:
        shared = eph_priv.exchange(srv_x_key)
    except ValueError as exc:
        raise CryptoError("X25519 key exchange failed") from exc
    salt = hashlib.sha256(bytes.fromhex(client_nonce) + srv_nonce_bytes).digest()
    c2s_key, s2c_key = _derive_session_keys(shared, salt)
    return EncryptedStream(
        sock,
        send_key=c2s_key,
        recv_key=s2c_key,
        send_aad=_AAD_C2S,
        recv_aad=_AAD_S2C,
        peer_pubkey=srv_pub,
    )


def server_handshake(
    sock: socket.socket,
    *,
    key_path: Optional[Path] = None,
    allowed_peers: Optional[Iterable[str]] = None,
) -> EncryptedStream:
    """Perform mutual X25519 + awseal Ed25519 handshake as server."""
    priv = _load_priv(key_path)
    pub_hex = awseal.public_key_hex(priv)
    allowed: Set[str] = {p.strip().lower() for p in (allowed_peers or ()) if p and p.strip()}

    raw_cli = _recv_packet(sock, _MAX_HANDSHAKE_BYTES)
    try:
        c_msg = json.loads(raw_cli.decode("utf-8"))
    except Exception as exc:
        raise CryptoError("invalid client handshake JSON") from exc
    if not isinstance(c_msg, dict):
        raise CryptoError("invalid client handshake object")

    if c_msg.get("proto") != PROTOCOL_VERSION or c_msg.get("role") != "client":
        _send_packet(sock, canonical_bytes({"error": "protocol_mismatch"}))
        raise CryptoError("unsupported awport protocol version")

    cli_pub = str(c_msg.get("pubkey") or "")
    cli_sig = str(c_msg.get("sig") or "")
    cli_x25519 = str(c_msg.get("x25519") or "")
    cli_nonce = str(c_msg.get("nonce") or "")
    c_body = {
        "proto": PROTOCOL_VERSION,
        "role": "client",
        "pubkey": cli_pub,
        "x25519": cli_x25519,
        "nonce": cli_nonce,
        "target": str(c_msg.get("target") or ""),
    }
    c_raw = canonical_bytes(c_body)
    try:
        awseal.load_public_key(cli_pub).verify(bytes.fromhex(cli_sig), c_raw)
    except Exception as exc:
        _send_packet(sock, canonical_bytes({"error": "invalid_signature"}))
        raise AuthError("client Ed25519 signature invalid") from exc

    if allowed and cli_pub.lower() not in allowed:
        _send_packet(sock, canonical_bytes({"error": "peer_not_allowed"}))
        raise AuthError(f"client pubkey {cli_pub[:12]} not in allowlist")

    # Validate client key-exchange inputs BEFORE signing & sending server reply.
    try:
        cli_x_key, cli_nonce_bytes = _parse_x25519_and_nonce(cli_x25519, cli_nonce, "client")
    except CryptoError:
        _send_packet(sock, canonical_bytes({"error": "invalid_key_exchange"}))
        raise

    eph_priv = X25519PrivateKey.generate()
    eph_pub_hex = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    srv_nonce = secrets.token_hex(16)

    try:
        shared = eph_priv.exchange(cli_x_key)
    except ValueError as exc:
        _send_packet(sock, canonical_bytes({"error": "invalid_key_exchange"}))
        raise CryptoError("X25519 key exchange failed") from exc

    s_body = {
        "proto": PROTOCOL_VERSION,
        "role": "server",
        "pubkey": pub_hex,
        "x25519": eph_pub_hex,
        "nonce": srv_nonce,
        "client_hash": hashlib.sha256(c_raw).hexdigest(),
    }
    s_msg = dict(s_body)
    s_msg["sig"] = priv.sign(canonical_bytes(s_body)).hex()
    _send_packet(sock, canonical_bytes(s_msg))

    salt = hashlib.sha256(cli_nonce_bytes + bytes.fromhex(srv_nonce)).digest()
    c2s_key, s2c_key = _derive_session_keys(shared, salt)
    return EncryptedStream(
        sock,
        send_key=s2c_key,
        recv_key=c2s_key,
        send_aad=_AAD_S2C,
        recv_aad=_AAD_C2S,
        peer_pubkey=cli_pub,
    )
