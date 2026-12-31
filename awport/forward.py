"""TCP, UDP, and forward-secret encrypted AitherNet forwarders + PortManager daemon."""
from __future__ import annotations

import contextlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from awport.crypto import (
    AuthError,
    CryptoError,
    EncryptedStream,
    client_handshake,
    server_handshake,
)
from awport.firewall import FirewallGate
from awport.store import (
    LeaseStore,
    PortLease,
    detect_mesh_ip,
    parse_duration,
    verify_forward,
)

_BUF_SIZE = 32768


class _ForwardBase:
    """Common lifecycle, byte/conn accounting, and TTL enforcement for all forwarders."""

    def __init__(self, lease: PortLease, firewall: FirewallGate, store: LeaseStore) -> None:
        self.lease = lease
        self.firewall = firewall
        self.store = store
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.active_conns = 0
        self.total_conns = 0
        self.denied_conns = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.last_error = ""
        self._thread: Optional[threading.Thread] = None

    def _add_bytes(self, direction: str, n: int) -> bool:
        with self._lock:
            if direction == "in":
                self.bytes_in += n
            else:
                self.bytes_out += n
            total = self.bytes_in + self.bytes_out
            return not (self.lease.max_bytes > 0 and total > self.lease.max_bytes)

    def _check_budget_and_ttl(self) -> Optional[str]:
        if self._stop.is_set() or self.lease.revoked:
            return "revoked"
        if self.lease.is_expired():
            return "expired"
        with self._lock:
            if self.lease.max_bytes > 0 and (self.bytes_in + self.bytes_out) >= self.lease.max_bytes:
                return "max_bytes_exceeded"
        return None

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "lease_id": self.lease.lease_id,
                "mode": self.lease.mode,
                "proto": self.lease.proto,
                "scope": self.lease.scope,
                "encrypted": self.lease.encrypted,
                "listen": f"{self.lease.listen_host}:{self.lease.listen_port}",
                "target": f"{self.lease.target_host}:{self.lease.target_port}",
                "ttl_remaining_s": self.lease.ttl_remaining_s(),
                "active_conns": self.active_conns,
                "total_conns": self.total_conns,
                "denied_conns": self.denied_conns,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "public_url": self.lease.public_url,
                "pubkey": self.lease.pubkey[:16],
                "last_error": self.last_error,
            }

    def stop(self) -> None:
        self._stop.set()


class TcpForwarder(_ForwardBase):
    """Firewall-gated, TTL-enforced bidirectional TCP forwarder."""

    def __init__(self, lease: PortLease, firewall: FirewallGate, store: LeaseStore) -> None:
        super().__init__(lease, firewall, store)
        self._srv: Optional[socket.socket] = None

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.lease.listen_host, int(self.lease.listen_port)))
            srv.listen(128)
            srv.settimeout(0.5)
        except Exception:
            srv.close()
            raise
        self._srv = srv
        self.lease.listen_port = srv.getsockname()[1]
        self._thread = threading.Thread(
            target=self._accept_loop, name=f"awport-tcp-{self.lease.lease_id}", daemon=True
        )
        self._thread.start()
        return self.lease.listen_port

    def _accept_loop(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            if self.lease.is_expired():
                self.stop()
                break
            try:
                cli, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer_ip = addr[0]
            reason = self._check_budget_and_ttl()
            if reason:
                cli.close()
                if reason == "expired":
                    self.stop()
                continue

            verdict = self.firewall.check_inbound(
                peer_ip, self.lease.listen_port, path=f"/awport/tcp/{self.lease.lease_id}"
            )
            if not verdict.allowed:
                with self._lock:
                    self.denied_conns += 1
                self.store.audit(
                    "denied_ingress",
                    lease_id=self.lease.lease_id,
                    peer_ip=peer_ip,
                    port=self.lease.listen_port,
                    verdict=verdict.verdict,
                    reason=verdict.reason,
                )
                self.store.emit_alert(
                    "failed",
                    f"blocked inbound TCP {peer_ip} -> :{self.lease.listen_port} ({verdict.verdict}: {verdict.reason})",
                    severity="warn",
                )
                cli.close()
                continue

            with self._lock:
                if self.lease.max_conns > 0 and self.active_conns >= self.lease.max_conns:
                    self.denied_conns += 1
                    cli.close()
                    continue
                self.active_conns += 1
                self.total_conns += 1

            threading.Thread(target=self._handle_conn, args=(cli,), daemon=True).start()

    def _pump(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        try:
            src.settimeout(2.0)
            while not self._stop.is_set():
                if self.lease.is_expired():
                    break
                try:
                    data = src.recv(_BUF_SIZE)
                except socket.timeout:
                    continue
                if not data:
                    break
                if not self._add_bytes(direction, len(data)):
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_conn(self, cli: socket.socket) -> None:
        up: Optional[socket.socket] = None
        try:
            up = socket.create_connection((self.lease.target_host, int(self.lease.target_port)), timeout=5.0)
            t1 = threading.Thread(target=self._pump, args=(cli, up, "in"), daemon=True)
            t2 = threading.Thread(target=self._pump, args=(up, cli, "out"), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError as exc:
            self.last_error = str(exc)
        finally:
            try:
                cli.close()
            except OSError:
                pass
            if up is not None:
                try:
                    up.close()
                except OSError:
                    pass
            with self._lock:
                self.active_conns = max(0, self.active_conns - 1)

    def stop(self) -> None:
        super().stop()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass


class UdpForwarder(_ForwardBase):
    """Firewall-gated, session-tracked bidirectional UDP datagram forwarder."""

    def __init__(
        self,
        lease: PortLease,
        firewall: FirewallGate,
        store: LeaseStore,
        *,
        session_idle_s: float = 60.0,
    ) -> None:
        super().__init__(lease, firewall, store)
        self._session_idle_s = session_idle_s
        self._sock: Optional[socket.socket] = None
        self._sessions: Dict[Tuple[str, int], Tuple[socket.socket, float]] = {}

    def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.lease.listen_host, int(self.lease.listen_port)))
            sock.settimeout(0.5)
        except Exception:
            sock.close()
            raise
        self._sock = sock
        self.lease.listen_port = sock.getsockname()[1]
        self._thread = threading.Thread(
            target=self._recv_loop, name=f"awport-udp-{self.lease.lease_id}", daemon=True
        )
        self._thread.start()
        return self.lease.listen_port

    def _recv_loop(self) -> None:
        assert self._sock is not None
        target = (self.lease.target_host, int(self.lease.target_port))
        while not self._stop.is_set():
            if self.lease.is_expired():
                self.stop()
                break
            try:
                data, client_addr = self._sock.recvfrom(65535)
            except socket.timeout:
                self._reap_idle()
                continue
            except OSError:
                break

            if self._check_budget_and_ttl():
                continue

            with self._lock:
                entry = self._sessions.get(client_addr)
            if entry is None:
                verdict = self.firewall.check_inbound(
                    client_addr[0], self.lease.listen_port, path=f"/awport/udp/{self.lease.lease_id}"
                )
                if not verdict.allowed:
                    with self._lock:
                        self.denied_conns += 1
                    self.store.audit(
                        "denied_ingress",
                        lease_id=self.lease.lease_id,
                        peer_ip=client_addr[0],
                        port=self.lease.listen_port,
                        proto="udp",
                        verdict=verdict.verdict,
                        reason=verdict.reason,
                    )
                    continue
                with self._lock:
                    if self.lease.max_conns > 0 and len(self._sessions) >= self.lease.max_conns:
                        self.denied_conns += 1
                        continue
                up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                up.settimeout(1.0)
                with self._lock:
                    if self.lease.max_conns > 0 and len(self._sessions) >= self.lease.max_conns:
                        self.denied_conns += 1
                        up.close()
                        continue
                    self._sessions[client_addr] = (up, time.monotonic())
                    self.active_conns = len(self._sessions)
                    self.total_conns += 1
                threading.Thread(target=self._upstream_reader, args=(client_addr, up), daemon=True).start()
            else:
                up = entry[0]
                with self._lock:
                    self._sessions[client_addr] = (up, time.monotonic())

            if self._add_bytes("in", len(data)):
                try:
                    up.sendto(data, target)
                except OSError as exc:
                    self.last_error = str(exc)

    def _upstream_reader(self, client_addr: Tuple[str, int], up: socket.socket) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, _ = up.recvfrom(65535)
            except socket.timeout:
                with self._lock:
                    entry = self._sessions.get(client_addr)
                    if entry is None or (time.monotonic() - entry[1]) > self._session_idle_s:
                        break
                continue
            except OSError:
                break
            with self._lock:
                if client_addr in self._sessions:
                    self._sessions[client_addr] = (up, time.monotonic())
            if self._add_bytes("out", len(data)):
                try:
                    self._sock.sendto(data, client_addr)
                except OSError:
                    break
        with self._lock:
            self._sessions.pop(client_addr, None)
            self.active_conns = len(self._sessions)
        try:
            up.close()
        except OSError:
            pass

    def _reap_idle(self) -> None:
        now = time.monotonic()
        stale: List[Tuple[Tuple[str, int], socket.socket]] = []
        with self._lock:
            for k, (up, ts) in list(self._sessions.items()):
                if now - ts > self._session_idle_s:
                    stale.append((k, up))
                    self._sessions.pop(k, None)
            self.active_conns = len(self._sessions)
        for _, up in stale:
            try:
                up.close()
            except OSError:
                pass

    def stop(self) -> None:
        super().stop()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        with self._lock:
            ups = [up for up, _ in self._sessions.values()]
            self._sessions.clear()
            self.active_conns = 0
        for up in ups:
            try:
                up.close()
            except OSError:
                pass


class EncryptedRelayServer(_ForwardBase):
    """Terminates ``awport/v1`` (X25519 + Ed25519 + AES-256-GCM) and forwards to a local/mesh target."""

    def __init__(self, lease: PortLease, firewall: FirewallGate, store: LeaseStore) -> None:
        super().__init__(lease, firewall, store)
        self.lease.encrypted = True
        self._srv: Optional[socket.socket] = None

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.lease.listen_host, int(self.lease.listen_port)))
            srv.listen(128)
            srv.settimeout(0.5)
        except Exception:
            srv.close()
            raise
        self._srv = srv
        self.lease.listen_port = srv.getsockname()[1]
        self._thread = threading.Thread(
            target=self._accept_loop, name=f"awport-rsrv-{self.lease.lease_id}", daemon=True
        )
        self._thread.start()
        return self.lease.listen_port

    def _accept_loop(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            if self.lease.is_expired():
                self.stop()
                break
            try:
                cli, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer_ip = addr[0]
            reason = self._check_budget_and_ttl()
            if reason:
                cli.close()
                if reason == "expired":
                    self.stop()
                continue
            verdict = self.firewall.check_inbound(
                peer_ip, self.lease.listen_port, path=f"/awport/relay/{self.lease.lease_id}"
            )
            if not verdict.allowed:
                with self._lock:
                    self.denied_conns += 1
                self.store.audit(
                    "denied_ingress",
                    lease_id=self.lease.lease_id,
                    peer_ip=peer_ip,
                    port=self.lease.listen_port,
                    verdict=verdict.verdict,
                    reason=verdict.reason,
                )
                cli.close()
                continue

            with self._lock:
                if self.lease.max_conns > 0 and self.active_conns >= self.lease.max_conns:
                    self.denied_conns += 1
                    cli.close()
                    continue
                self.active_conns += 1
                self.total_conns += 1
            threading.Thread(target=self._handle_encrypted, args=(cli, peer_ip), daemon=True).start()

    def _handle_encrypted(self, cli: socket.socket, peer_ip: str) -> None:
        up: Optional[socket.socket] = None
        try:
            cli.settimeout(10.0)
            stream = server_handshake(
                cli,
                key_path=self.store.key_path,
                allowed_peers=self.lease.allowed_peers,
            )
            up = socket.create_connection((self.lease.target_host, int(self.lease.target_port)), timeout=5.0)
            self._bridge_stream_and_socket(stream, up, peer_ip)
        except (AuthError, CryptoError) as exc:
            with self._lock:
                self.denied_conns += 1
            self.last_error = str(exc)
            self.store.audit(
                "auth_fail",
                lease_id=self.lease.lease_id,
                peer_ip=peer_ip,
                error=str(exc),
            )
            self.firewall.report_threat(
                peer_ip,
                "awport_crypto_auth_failure",
                str(exc),
                severity="high",
                auto_block=False,
                data={"lease_id": self.lease.lease_id, "port": self.lease.listen_port},
            )
            self.store.emit_alert(
                "failed",
                f"rejected encrypted relay peer {peer_ip} on :{self.lease.listen_port} ({exc})",
                severity="warn",
            )
        except OSError as exc:
            self.last_error = str(exc)
        finally:
            try:
                cli.close()
            except OSError:
                pass
            if up is not None:
                try:
                    up.close()
                except OSError:
                    pass
            with self._lock:
                self.active_conns = max(0, self.active_conns - 1)

    def _bridge_stream_and_socket(self, stream: EncryptedStream, raw: socket.socket, peer_ip: str) -> None:
        def _enc_to_raw() -> None:
            try:
                stream.sock.settimeout(2.0)
                while not self._stop.is_set():
                    if self.lease.is_expired():
                        break
                    try:
                        chunk = stream.recv_chunk()
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    if not self._add_bytes("in", len(chunk)):
                        break
                    raw.sendall(chunk)
            except CryptoError as exc:
                self.last_error = str(exc)
                self.firewall.report_threat(
                    peer_ip, "awport_tampered_frame", str(exc), severity="critical", auto_block=True
                )
            except OSError:
                pass
            finally:
                try:
                    raw.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def _raw_to_enc() -> None:
            try:
                raw.settimeout(2.0)
                while not self._stop.is_set():
                    if self.lease.is_expired():
                        break
                    try:
                        chunk = raw.recv(_BUF_SIZE)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    if not self._add_bytes("out", len(chunk)):
                        break
                    stream.send_chunk(chunk)
                stream.send_eof()
            except OSError:
                pass

        t1 = threading.Thread(target=_enc_to_raw, daemon=True)
        t2 = threading.Thread(target=_raw_to_enc, daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

    def stop(self) -> None:
        super().stop()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass


class EncryptedRelayClient(_ForwardBase):
    """Binds a local TCP port and tunnels every connection encrypted (``awport/v1``) to a relay server."""

    def __init__(self, lease: PortLease, firewall: FirewallGate, store: LeaseStore) -> None:
        super().__init__(lease, firewall, store)
        self.lease.encrypted = True
        self._srv: Optional[socket.socket] = None

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.lease.listen_host, int(self.lease.listen_port)))
            srv.listen(128)
            srv.settimeout(0.5)
        except Exception:
            srv.close()
            raise
        self._srv = srv
        self.lease.listen_port = srv.getsockname()[1]
        self._thread = threading.Thread(
            target=self._accept_loop, name=f"awport-rcli-{self.lease.lease_id}", daemon=True
        )
        self._thread.start()
        return self.lease.listen_port

    def _accept_loop(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            if self.lease.is_expired():
                self.stop()
                break
            try:
                cli, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            peer_ip = addr[0]
            reason = self._check_budget_and_ttl()
            if reason:
                cli.close()
                if reason == "expired":
                    self.stop()
                continue
            verdict = self.firewall.check_inbound(
                peer_ip, self.lease.listen_port, path=f"/awport/relay-client/{self.lease.lease_id}"
            )
            if not verdict.allowed:
                with self._lock:
                    self.denied_conns += 1
                self.store.audit(
                    "denied_ingress",
                    lease_id=self.lease.lease_id,
                    peer_ip=peer_ip,
                    port=self.lease.listen_port,
                    verdict=verdict.verdict,
                    reason=verdict.reason,
                )
                cli.close()
                continue
            with self._lock:
                if self.lease.max_conns > 0 and self.active_conns >= self.lease.max_conns:
                    self.denied_conns += 1
                    cli.close()
                    continue
                self.active_conns += 1
                self.total_conns += 1
            threading.Thread(target=self._handle_local, args=(cli,), daemon=True).start()

    def _handle_local(self, cli: socket.socket) -> None:
        up: Optional[socket.socket] = None
        try:
            up = socket.create_connection((self.lease.target_host, int(self.lease.target_port)), timeout=5.0)
            up.settimeout(10.0)
            stream = client_handshake(
                up,
                key_path=self.store.key_path,
                expect_peer=self.lease.expect_peer,
                target_hint=self.lease.lease_id,
            )

            def _cli_to_enc() -> None:
                try:
                    cli.settimeout(2.0)
                    while not self._stop.is_set():
                        if self.lease.is_expired():
                            break
                        try:
                            chunk = cli.recv(_BUF_SIZE)
                        except socket.timeout:
                            continue
                        if not chunk:
                            break
                        if not self._add_bytes("in", len(chunk)):
                            break
                        stream.send_chunk(chunk)
                    stream.send_eof()
                except OSError:
                    pass

            def _enc_to_cli() -> None:
                try:
                    stream.sock.settimeout(2.0)
                    while not self._stop.is_set():
                        if self.lease.is_expired():
                            break
                        try:
                            chunk = stream.recv_chunk()
                        except socket.timeout:
                            continue
                        if not chunk:
                            break
                        if not self._add_bytes("out", len(chunk)):
                            break
                        cli.sendall(chunk)
                except (CryptoError, OSError) as exc:
                    self.last_error = str(exc)
                finally:
                    try:
                        cli.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=_cli_to_enc, daemon=True)
            t2 = threading.Thread(target=_enc_to_cli, daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except (AuthError, CryptoError, OSError) as exc:
            self.last_error = str(exc)
            with self._lock:
                self.denied_conns += 1
        finally:
            try:
                cli.close()
            except OSError:
                pass
            if up is not None:
                try:
                    up.close()
                except OSError:
                    pass
            with self._lock:
                self.active_conns = max(0, self.active_conns - 1)

    def stop(self) -> None:
        super().stop()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass


class PortManager:
    """Manages active leased forwards, enforces firewall gates, reaps expired TTLs, and watches drift."""

    def __init__(
        self,
        store: LeaseStore,
        firewall: FirewallGate,
        *,
        reaper_interval_s: float = 5.0,
    ) -> None:
        self.store = store
        self.firewall = firewall
        self._reaper_interval_s = reaper_interval_s
        self._lock = threading.Lock()
        self._active: Dict[str, _ForwardBase] = {}
        self._tunnels: Dict[str, Any] = {}
        self._stop = threading.Event()
        self._reaper_thread = threading.Thread(target=self._reaper_loop, daemon=True, name="awport-reaper")
        self._reaper_thread.start()

    def open_lease(
        self,
        *,
        mode: str,
        proto: str,
        listen_host: str,
        listen_port: int,
        target_host: str,
        target_port: int,
        scope: str = "local",
        ttl_s: float = 3600.0,
        max_conns: int = 256,
        max_bytes: int = 0,
        allowed_peers: Optional[List[str]] = None,
        expect_peer: str = "",
    ) -> Dict[str, Any]:
        # Egress firewall check via awwall BEFORE opening anything
        egress = self.firewall.check_egress(target_host, target_port)
        if not egress.allowed:
            self.store.audit(
                "denied_egress",
                mode=mode,
                target=f"{target_host}:{target_port}",
                verdict=egress.verdict,
                reason=egress.reason,
            )
            self.store.emit_alert(
                "failed",
                f"denied egress forward to `{target_host}:{target_port}` ({egress.reason})",
                severity="warn",
            )
            raise PermissionError(f"awwall denied egress to {target_host}:{target_port}: {egress.reason}")

        now = time.time()
        lease = PortLease(
            mode=mode,
            proto=proto.lower(),
            listen_host=listen_host,
            listen_port=int(listen_port),
            target_host=target_host,
            target_port=int(target_port),
            scope=scope,
            created_at=now,
            expires_at=(now + ttl_s) if ttl_s > 0 else 0.0,
            max_conns=max_conns,
            max_bytes=max_bytes,
            allowed_peers=list(allowed_peers or []),
            expect_peer=expect_peer,
            encrypted=(mode in ("relay-serve", "relay-connect")),
        )

        if mode == "relay-serve":
            fwd: _ForwardBase = EncryptedRelayServer(lease, self.firewall, self.store)
        elif mode == "relay-connect":
            fwd = EncryptedRelayClient(lease, self.firewall, self.store)
        elif lease.proto == "udp":
            fwd = UdpForwarder(lease, self.firewall, self.store)
        else:
            fwd = TcpForwarder(lease, self.firewall, self.store)

        bound_port = fwd.start()
        lease.listen_port = bound_port
        lease = self.store.sign(lease)
        fwd.lease = lease

        # Optional public HTTPS exposure via awtunnel when scope == "public"
        if scope == "public":
            try:
                tun_handle, pub_url = _start_public_tunnel(
                    bound_port,
                    local_host=(
                        "127.0.0.1"
                        if lease.listen_host in ("0.0.0.0", "", "::")
                        else lease.listen_host
                    ),
                )
                lease.public_url = pub_url
                lease = self.store.sign(lease)
                fwd.lease = lease
                with self._lock:
                    self._tunnels[lease.lease_id] = tun_handle
            except Exception as exc:  # noqa: BLE001
                fwd.stop()
                raise RuntimeError(f"awtunnel public expose failed: {exc}") from exc

        self.store.save_lease(lease)
        with self._lock:
            self._active[lease.lease_id] = fwd

        self.store.audit(
            "open",
            lease_id=lease.lease_id,
            mode=lease.mode,
            proto=lease.proto,
            scope=lease.scope,
            encrypted=lease.encrypted,
            listen=f"{lease.listen_host}:{lease.listen_port}",
            target=f"{lease.target_host}:{lease.target_port}",
            expires_at=lease.expires_at,
            pubkey=lease.pubkey,
            sha256=lease.sha256,
        )
        if lease.scope in ("mesh", "aithernet", "public") or lease.encrypted:
            self.store.emit_alert(
                "started",
                f"opened {lease.mode} ({lease.proto}, scope={lease.scope}, enc={lease.encrypted}) "
                f"`{lease.listen_host}:{lease.listen_port}` → `{lease.target_host}:{lease.target_port}`",
            )
        return fwd.stats()

    def close_lease(self, lease_id: str, *, reason: str = "closed") -> bool:
        with self._lock:
            fwd = self._active.pop(lease_id, None)
            tun = self._tunnels.pop(lease_id, None)
        if tun is not None:
            try:
                if hasattr(tun, "close"):
                    tun.close()
                elif hasattr(tun, "down"):
                    tun.down()
            except Exception:  # noqa: BLE001
                pass
        if fwd is not None:
            fwd.lease.revoked = True
            fwd.stop()
            self.store.remove_lease(lease_id)
            self.store.audit(
                reason,
                lease_id=lease_id,
                bytes_in=fwd.bytes_in,
                bytes_out=fwd.bytes_out,
                total_conns=fwd.total_conns,
                denied_conns=fwd.denied_conns,
            )
            return True
        return self.store.remove_lease(lease_id)

    def list_active(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._active.values())
        return [f.stats() for f in items]

    def verify_all(self, lease_id: str = "") -> List[Dict[str, Any]]:
        with self._lock:
            if lease_id and lease_id in self._active:
                items = [self._active[lease_id]]
            else:
                items = list(self._active.values())
        results = []
        for f in items:
            lease = f.lease
            probe = verify_forward(
                lease.listen_host,
                lease.listen_port,
                lease.target_host,
                lease.target_port,
                proto=lease.proto,
            )
            sig = self.store.verify_lease(lease)
            results.append({
                "lease_id": lease.lease_id,
                "mode": lease.mode,
                "listen": f"{lease.listen_host}:{lease.listen_port}",
                "target": f"{lease.target_host}:{lease.target_port}",
                "lease_sig_ok": sig["ok"],
                "expired": lease.is_expired(),
                **probe,
            })
        return results

    def _reaper_loop(self) -> None:
        while not self._stop.wait(self._reaper_interval_s):
            expired_ids: List[str] = []
            with self._lock:
                for lid, f in list(self._active.items()):
                    if f.lease.is_expired():
                        expired_ids.append(lid)
            for lid in expired_ids:
                self.close_lease(lid, reason="expired")

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock:
            ids = list(self._active.keys())
        for lid in ids:
            self.close_lease(lid, reason="shutdown")


class _PublicTunnelHandle:
    """Runs an async ``awtunnel.AitherTunnel`` on a dedicated daemon event-loop thread."""

    def __init__(self, tun: Any, loop: Any, thread: threading.Thread) -> None:
        self._tun = tun
        self._loop = loop
        self._thread = thread

    def close(self) -> None:
        import asyncio

        try:
            with contextlib.suppress(Exception):
                if self._loop.is_running():
                    fut = asyncio.run_coroutine_threadsafe(self._tun.stop(), self._loop)
                    fut.result(timeout=10.0)
        finally:
            with contextlib.suppress(Exception):
                self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=2.0)


def _start_public_tunnel(bound_port: int, *, local_host: str = "127.0.0.1") -> Tuple[Any, str]:
    """Start an ``awtunnel.AitherTunnel`` for ``local_host:bound_port`` and return (handle, url)."""
    import asyncio

    import awtunnel

    tun = awtunnel.AitherTunnel(local_port=int(bound_port), local_host=local_host)
    if hasattr(tun, "up") and not hasattr(tun, "start"):
        status = tun.up(port=bound_port)
        return tun, str(getattr(status, "url", "") or status or "")

    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def _run_loop() -> None:
        asyncio.set_event_loop(loop)
        ready.set()
        loop.run_forever()
        loop.close()

    thread = threading.Thread(target=_run_loop, daemon=True, name=f"awport-tun-{bound_port}")
    thread.start()
    ready.wait(timeout=5.0)
    try:
        url = asyncio.run_coroutine_threadsafe(tun.start(), loop).result(timeout=45.0)
    except Exception:
        with contextlib.suppress(Exception):
            loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=2.0)
        raise
    return _PublicTunnelHandle(tun, loop, thread), str(url or "")


_MAX_CONTROL_BODY = 65536


class _PayloadTooLargeError(ValueError):
    """Raised when a control-plane HTTP request exceeds the body size cap."""


def create_control_server(
    manager: PortManager,
    *,
    host: str = "127.0.0.1",
    port: int = 47965,
) -> ThreadingHTTPServer:
    """Localhost-only HTTP control plane for the persistent ``awport daemon``."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code: int, body: Any) -> None:
            raw = json.dumps(body, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self) -> Dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                n = int(raw_len)
            except ValueError as exc:
                raise ValueError(f"invalid Content-Length: {raw_len!r}") from exc
            if n < 0:
                raise ValueError("negative Content-Length")
            if n > _MAX_CONTROL_BODY:
                raise _PayloadTooLargeError(f"request body too large: {n} > {_MAX_CONTROL_BODY}")
            doc = json.loads((self.rfile.read(n) or b"{}").decode("utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("request body must be a JSON object")
            return doc

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {
                    "ok": True,
                    "active": len(manager.list_active()),
                    "mesh_ip": detect_mesh_ip(),
                    "pubkey": manager.store.pubkey_hex(),
                })
            elif self.path == "/leases":
                self._send(200, {"leases": manager.list_active()})
            elif self.path.startswith("/verify"):
                lid = self.path.split("?id=")[1] if "?id=" in self.path else ""
                self._send(200, {"checks": manager.verify_all(lid)})
            elif self.path == "/firewall":
                self._send(200, manager.firewall.status())
            elif self.path == "/audit/verify":
                self._send(200, manager.store.audit_verify())
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            try:
                doc = self._body()
                if self.path == "/open":
                    ttl_s = parse_duration(doc.get("ttl", "1h"))
                    res = manager.open_lease(
                        mode=str(doc.get("mode") or "forward"),
                        proto=str(doc.get("proto") or "tcp"),
                        listen_host=str(doc.get("listen_host") or "127.0.0.1"),
                        listen_port=int(doc.get("listen_port") or 0),
                        target_host=str(doc["target_host"]),
                        target_port=int(doc["target_port"]),
                        scope=str(doc.get("scope") or "local"),
                        ttl_s=ttl_s,
                        max_conns=int(doc.get("max_conns") or 256),
                        max_bytes=int(doc.get("max_bytes") or 0),
                        allowed_peers=list(doc.get("allowed_peers") or []),
                        expect_peer=str(doc.get("expect_peer") or ""),
                    )
                    self._send(200, res)
                elif self.path == "/close":
                    ok = manager.close_lease(str(doc.get("lease_id") or ""))
                    self._send(200 if ok else 404, {"closed": ok})
                else:
                    self._send(404, {"error": "not found"})
            except _PayloadTooLargeError as exc:
                self._send(413, {"error": str(exc)})
            except PermissionError as exc:
                self._send(403, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send(400, {"error": str(exc)})

    return ThreadingHTTPServer((host, int(port)), Handler)
