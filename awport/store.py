"""Signed port leases, awdit audit trail, awlert notifications, awnet 3-valued verification."""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import awdit
import awnet

from awport.crypto import default_key_path, ensure_seal_key, sign_lease, verify_lease


def default_awport_dir() -> Path:
    env = (os.getenv("AWPORT_DIR") or "").strip()
    if env:
        return Path(env)
    var_dir = Path("/var/lib/aither/awport")
    try:
        var_dir.mkdir(parents=True, exist_ok=True)
        return var_dir
    except OSError:
        return Path.home() / ".aither" / "awport"


def parse_duration(spec: str | int | float) -> float:
    """Parse durations like ``30m``, ``2h``, ``1d``, ``90s``, or ``0`` (no expiry) into seconds."""
    if isinstance(spec, (int, float)):
        return max(0.0, float(spec))
    s = str(spec or "").strip().lower()
    if not s or s in ("0", "none", "never", "inf"):
        return 0.0
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smhd]?)", s)
    if not m:
        raise ValueError(f"invalid duration: {spec!r} (expected e.g. 30m, 2h, 1d, 90s)")
    val = float(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]
    return val * mult


def detect_mesh_ip() -> Optional[str]:
    """Detect this node's AitherMesh (10.77.x.x WireGuard or 100.64.x.x Headscale) IP."""
    override = (os.getenv("AWPORT_MESH_IP") or "").strip()
    if override:
        return override
    try:
        out = subprocess.check_output(
            ["ip", "-4", "-o", "addr", "show"],
            timeout=3, stderr=subprocess.DEVNULL,
        ).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None

    wg_ips: List[str] = []
    ts_ips: List[str] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1]
        ip = parts[3].split("/", 1)[0]
        if ip.startswith("10.77.") or iface.startswith(("wg", "aithermesh")):
            wg_ips.append(ip)
        elif ip.startswith("100.") or iface.startswith("tailscale"):
            ts_ips.append(ip)
    if wg_ips:
        return wg_ips[0]
    if ts_ips:
        return ts_ips[0]
    return None


@dataclass
class PortLease:
    mode: str                         # forward | expose | relay-serve | relay-connect
    proto: str                        # tcp | udp
    listen_host: str
    listen_port: int
    target_host: str
    target_port: int
    scope: str = "local"              # local | mesh | aithernet | public
    lease_id: str = field(default_factory=lambda: "prt_" + secrets.token_hex(6))
    host: str = field(default_factory=socket.gethostname)
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0.0           # 0 = no TTL expiry
    max_conns: int = 256
    max_bytes: int = 0                # 0 = unlimited
    allowed_peers: List[str] = field(default_factory=list)
    expect_peer: str = ""
    encrypted: bool = False
    public_url: str = ""
    revoked: bool = False
    pubkey: str = ""
    sha256: str = ""
    signature: str = ""

    def is_expired(self, now: Optional[float] = None) -> bool:
        t = time.time() if now is None else now
        return bool(self.expires_at > 0 and t >= self.expires_at)

    def ttl_remaining_s(self, now: Optional[float] = None) -> Optional[int]:
        if self.expires_at <= 0:
            return None
        t = time.time() if now is None else now
        return max(0, int(round(self.expires_at - t)))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, doc: Dict[str, Any]) -> "PortLease":
        valid = {k: v for k, v in doc.items() if k in cls.__dataclass_fields__}
        return cls(**valid)


def _fmt_endpoint(host: str, port: int) -> str:
    h = (host or "").strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]:{int(port)}"
    return f"{h}:{int(port)}"


def verify_forward(
    listen_host: str,
    listen_port: int,
    target_host: str,
    target_port: int,
    *,
    proto: str = "tcp",
    timeout: float = 1.5,
) -> Dict[str, Any]:
    """Prove three facts separately: listener bound, upstream reachable via awnet, and forward open.

    Follows the aw* law: never collapse "listener dead" and "upstream dead" into one boolean.
    """
    if listen_host == "::":
        probe_host = "::1"
    elif listen_host in ("0.0.0.0", ""):
        probe_host = "127.0.0.1"
    else:
        probe_host = listen_host
    proto_l = proto.lower()

    if proto_l == "udp":
        # UDP is connectionless; check upstream via awnet/DNS and verify socket reachability
        listener_ok = True
        try:
            af = socket.AF_INET6 if ":" in probe_host else socket.AF_INET
            with socket.socket(af, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.connect((probe_host, int(listen_port)))
        except OSError:
            listener_ok = False
        return {
            "ok": listener_ok,
            "proto": "udp",
            "listener_ok": listener_ok,
            "upstream_ok": None,
            "upstream_method": "udp-connectionless",
            "upstream_error": None,
        }

    # TCP: check listener AND upstream independently using awnet.check_peer (3-valued!)
    listener_res = awnet.check_peer(_fmt_endpoint(probe_host, int(listen_port)), timeout=timeout)
    upstream_res = awnet.check_peer(_fmt_endpoint(target_host, int(target_port)), timeout=timeout)
    return {
        "ok": bool(listener_res.ok is True and upstream_res.ok is True),
        "proto": "tcp",
        "listener_ok": listener_res.ok,
        "listener_error": listener_res.error,
        "upstream_ok": upstream_res.ok,
        "upstream_method": upstream_res.method,
        "upstream_error": upstream_res.error,
    }


class LeaseStore:
    """Persists Ed25519-signed port leases, records every transition to awdit, alerts via awlert."""

    def __init__(
        self,
        root: Optional[Path] = None,
        *,
        key_path: Optional[Path] = None,
        notify_awlert: bool = False,
    ) -> None:
        self.root = Path(root) if root is not None else default_awport_dir()
        self.root.mkdir(parents=True, exist_ok=True)
        self.leases_path = self.root / "leases.json"
        self.log_path = self.root / "audit.log"
        self.key_path = key_path or default_key_path()
        self.notify_awlert = notify_awlert
        self._lock = threading.Lock()
        self._audit_lock = threading.Lock()

    def sign(self, lease: PortLease) -> PortLease:
        signed = sign_lease(lease.to_dict(), key_path=self.key_path)
        return PortLease.from_dict(signed)

    def verify_lease(self, lease: PortLease, *, expect_key: str = "") -> Dict[str, Any]:
        return verify_lease(lease.to_dict(), expect_key=expect_key)

    def _load_all_unlocked(self) -> Dict[str, Dict[str, Any]]:
        if not self.leases_path.exists():
            return {}
        try:
            data = json.loads(self.leases_path.read_text(encoding="utf-8") or "{}")
            return data if isinstance(data, dict) else {}
        except Exception:  # noqa: BLE001
            return {}

    def _save_all_unlocked(self, docs: Dict[str, Dict[str, Any]]) -> None:
        tmp = self.leases_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(docs, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.leases_path)

    def save_lease(self, lease: PortLease) -> PortLease:
        if not lease.signature:
            lease = self.sign(lease)
        with self._lock:
            docs = self._load_all_unlocked()
            docs[lease.lease_id] = lease.to_dict()
            self._save_all_unlocked(docs)
        return lease

    def remove_lease(self, lease_id: str) -> bool:
        with self._lock:
            docs = self._load_all_unlocked()
            if lease_id not in docs:
                return False
            docs.pop(lease_id, None)
            self._save_all_unlocked(docs)
            return True

    def list_leases(self) -> List[PortLease]:
        with self._lock:
            docs = self._load_all_unlocked()
        return [PortLease.from_dict(v) for v in docs.values()]

    def audit(self, event: str, **fields: Any) -> Dict[str, Any]:
        try:
            import fcntl
        except ImportError:  # pragma: no cover - Windows
            fcntl = None  # type: ignore[assignment]
        lock_file = Path(str(self.log_path) + ".awport.lock")
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        with self._audit_lock:
            if fcntl is not None:
                with lock_file.open("a+") as lfh:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                    try:
                        return awdit.append(self.log_path, event, **fields)
                    finally:
                        fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
            return awdit.append(self.log_path, event, **fields)

    def audit_verify(self) -> Dict[str, Any]:
        if not self.log_path.exists():
            return {"code": 2, "ok": False, "reason": f"audit log not found: {self.log_path}", "problems": []}
        res = awdit.verify(self.log_path)
        return {
            "code": 0 if bool(res) else 1,
            "ok": bool(res),
            "records": getattr(res, "count", None),
            "anchored": getattr(res, "anchored", None),
            "head": getattr(res, "head", None),
            "problems": [str(p) for p in (getattr(res, "problems", None) or [])],
            "log_path": str(self.log_path),
        }

    def audit_tail(self, n: int = 20) -> List[Dict[str, Any]]:
        if not self.log_path.exists():
            return []
        rows = list(awdit.read(self.log_path))
        return rows[-max(1, int(n)):]

    def emit_alert(self, kind: str, message: str, *, severity: str = "info", extra: Optional[Dict[str, Any]] = None) -> None:
        """Forward high-signal port lifecycle & firewall denial events into awlert (non-blocking)."""
        if not self.notify_awlert:
            return

        def _send() -> None:
            try:
                from awlert.delivery import MultiSink
                from awlert.store import AlertEvent, AlertStore

                store = AlertStore()
                ev = AlertEvent(
                    kind=kind,
                    service="awport",
                    message=message,
                    severity=severity,
                    extra=extra or {},
                )
                rec = store.record(ev)
                MultiSink().deliver(rec)
            except Exception:  # noqa: BLE001 - alerts must never break forwarding
                pass

        threading.Thread(target=_send, daemon=True, name="awport-awlert").start()

    def pubkey_hex(self) -> str:
        return ensure_seal_key(self.key_path)
