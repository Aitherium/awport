"""Comprehensive tests for awport: awseal, awwall, AitherFirewall, TCP, UDP, encrypted relay, TTL, awdit."""
from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import awwall
import pytest

from awport.crypto import (
    AuthError,
    CryptoError,
    client_handshake,
    server_handshake,
    sign_lease,
    verify_lease,
)
from awport.firewall import FirewallGate
from awport.forward import PortManager, create_control_server
from awport.store import LeaseStore, parse_duration


def _start_mock_firewall(verdict_fn):
    threats = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            raw = json.dumps({"status": "healthy"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            doc = json.loads(self.rfile.read(n).decode() or "{}")
            if self.path == "/firewall/evaluate":
                out = verdict_fn(doc)
            elif self.path == "/firewall/zone/lookup":
                out = {"ip": doc.get("ip"), "zone": "mesh", "zone_policy": {"default": "allow"}}
            elif self.path == "/firewall/threat-report":
                threats.append(doc)
                out = {"received": True, "blocked": bool(doc.get("auto_block"))}
            else:
                out = {}
            raw = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1], threats


def test_signed_lease_and_tamper_detection(tmp_path):
    kp = tmp_path / "k.pem"
    signed = sign_lease({"lease_id": "prt_1", "listen_port": 8080, "target_host": "10.77.0.5"}, key_path=kp)
    ver = verify_lease(signed, expect_key=signed["pubkey"])
    assert ver["ok"] and ver["signature_ok"] and ver["content_ok"] and ver["key_match"]

    tampered = dict(signed)
    tampered["listen_port"] = 22
    bad = verify_lease(tampered)
    assert bad["ok"] is False and bad["content_ok"] is False and bad["signature_ok"] is False


def test_awwall_egress_fail_closed_and_aither_firewall_strict_mode(tmp_path):
    # Empty awwall policy blocks external host
    gate = FirewallGate(awwall_policy=awwall.Policy([]), firewall_url="", strict_egress=False)
    assert gate.check_egress("8.8.8.8", 443).allowed is False
    # Implicit mesh allowed unless strict_egress=True
    assert gate.check_egress("10.77.0.5", 11434).allowed is True
    strict_gate = FirewallGate(awwall_policy=awwall.Policy([]), firewall_url="http://127.0.0.1:1", strict_egress=True, strict_firewall=True, timeout_s=0.3)
    assert strict_gate.check_egress("10.77.0.5", 11434).allowed is False
    # Strict firewall fails closed when AitherFirewall is unreachable
    in_v = strict_gate.check_inbound("10.77.0.9", 8080)
    assert in_v.allowed is False and in_v.verdict == "unreachable"

    # Explicit awwall rule allows exact target
    allow_gate = FirewallGate(
        awwall_policy=awwall.Policy([awwall.AllowRule("10.77.0.5", "exact", "gpu node")]),
        firewall_url="",
        strict_egress=True,
    )
    v = allow_gate.check_egress("10.77.0.5", 11434)
    assert v.allowed is True and v.layer == "awwall"


def test_aither_firewall_inbound_deny_and_tcp_udp_forwarding_and_ttl(tmp_path):
    allow_flag = {"allow": False}
    fw_srv, fw_port, _ = _start_mock_firewall(
        lambda d: {"verdict": "allowed" if allow_flag["allow"] else "denied", "zone": "mesh", "rule_name": "test-rule"}
    )

    tcp_up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_up.bind(("127.0.0.1", 0))
    tcp_up.listen(8)
    tcp_up_port = tcp_up.getsockname()[1]

    def _tcp_echo():
        while True:
            try:
                c, _ = tcp_up.accept()
            except OSError:
                break
            d = c.recv(4096)
            if d:
                c.sendall(b"OK:" + d)
            c.close()

    threading.Thread(target=_tcp_echo, daemon=True).start()

    udp_up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_up.bind(("127.0.0.1", 0))
    udp_up_port = udp_up.getsockname()[1]

    def _udp_echo():
        while True:
            try:
                d, a = udp_up.recvfrom(4096)
                udp_up.sendto(b"U:" + d, a)
            except OSError:
                break

    threading.Thread(target=_udp_echo, daemon=True).start()

    store = LeaseStore(tmp_path / "st", key_path=tmp_path / "k.pem")
    gate = FirewallGate(
        awwall_policy=awwall.Policy([awwall.AllowRule("127.0.0.1", "exact")]),
        firewall_url=f"http://127.0.0.1:{fw_port}",
        strict_egress=True,
        strict_firewall=True,
    )
    mgr = PortManager(store, gate, reaper_interval_s=0.2)
    try:
        # Denied inbound by AitherFirewall closes connection and increments denied_conns
        info = mgr.open_lease(
            mode="forward", proto="tcp", listen_host="127.0.0.1", listen_port=0,
            target_host="127.0.0.1", target_port=tcp_up_port, ttl_s=60,
        )
        p = int(info["listen"].split(":")[1])
        with socket.create_connection(("127.0.0.1", p), timeout=2.0) as s:
            try:
                s.sendall(b"blocked")
                got = s.recv(64)
            except (ConnectionResetError, BrokenPipeError):
                got = b""
            assert got == b""

        # Now flip AitherFirewall to allowed -> TCP forward works!
        allow_flag["allow"] = True
        with socket.create_connection(("127.0.0.1", p), timeout=2.0) as s:
            s.sendall(b"hello")
            assert s.recv(64) == b"OK:hello"

        # UDP forward works!
        uinfo = mgr.open_lease(
            mode="forward", proto="udp", listen_host="127.0.0.1", listen_port=0,
            target_host="127.0.0.1", target_port=udp_up_port, ttl_s=60,
        )
        up = int(uinfo["listen"].split(":")[1])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as us:
            us.settimeout(2.0)
            us.sendto(b"datagram", ("127.0.0.1", up))
            reply, _ = us.recvfrom(64)
            assert reply == b"U:datagram"

        # Short TTL lease auto-reaps!
        short = mgr.open_lease(
            mode="forward", proto="tcp", listen_host="127.0.0.1", listen_port=0,
            target_host="127.0.0.1", target_port=tcp_up_port, ttl_s=0.4,
        )
        time.sleep(0.9)
        active_ids = [x["lease_id"] for x in mgr.list_active()]
        assert short["lease_id"] not in active_ids

        # awdit chain is valid and contains denied_ingress + expired
        assert store.audit_verify()["ok"] is True
        events = [r["event"] for r in store.audit_tail(50)]
        assert "denied_ingress" in events and "expired" in events
    finally:
        mgr.shutdown()
        tcp_up.close()
        udp_up.close()
        fw_srv.shutdown()
        fw_srv.server_close()


def test_encrypted_relay_mutual_auth_tamper_and_threat_report(tmp_path):
    fw_srv, fw_port, threats = _start_mock_firewall(
        lambda d: {"verdict": "allowed", "zone": "aithernet", "rule_name": "relay-ok"}
    )
    tcp_up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_up.bind(("127.0.0.1", 0))
    tcp_up.listen(8)
    tcp_up_port = tcp_up.getsockname()[1]

    def _echo():
        while True:
            try:
                c, _ = tcp_up.accept()
            except OSError:
                break
            d = c.recv(4096)
            if d:
                c.sendall(b"ENC:" + d)
            c.close()

    threading.Thread(target=_echo, daemon=True).start()

    srv_store = LeaseStore(tmp_path / "srv", key_path=tmp_path / "srv.pem")
    cli_store = LeaseStore(tmp_path / "cli", key_path=tmp_path / "cli.pem")
    bad_key = tmp_path / "bad.pem"
    srv_pub = srv_store.pubkey_hex()
    cli_pub = cli_store.pubkey_hex()
    gate = FirewallGate(
        awwall_policy=awwall.Policy([awwall.AllowRule("127.0.0.1", "exact")]),
        firewall_url=f"http://127.0.0.1:{fw_port}",
        strict_egress=True,
        strict_firewall=True,
    )
    mgr_srv = PortManager(srv_store, gate)
    mgr_cli = PortManager(cli_store, gate)
    try:
        rs = mgr_srv.open_lease(
            mode="relay-serve", proto="tcp", listen_host="127.0.0.1", listen_port=0,
            target_host="127.0.0.1", target_port=tcp_up_port, scope="aithernet",
            allowed_peers=[cli_pub],
        )
        rs_port = int(rs["listen"].split(":")[1])
        rc = mgr_cli.open_lease(
            mode="relay-connect", proto="tcp", listen_host="127.0.0.1", listen_port=0,
            target_host="127.0.0.1", target_port=rs_port, scope="aithernet",
            expect_peer=srv_pub,
        )
        rc_port = int(rc["listen"].split(":")[1])

        # Authorized mutual X25519+Ed25519+AES-256-GCM tunnel succeeds
        with socket.create_connection(("127.0.0.1", rc_port), timeout=3.0) as s:
            s.sendall(b"classified-payload")
            assert s.recv(64) == b"ENC:classified-payload"

        # Unauthorized client key is rejected and reported to AitherFirewall
        with socket.create_connection(("127.0.0.1", rs_port), timeout=2.0) as s:
            with pytest.raises(AuthError):
                client_handshake(s, key_path=bad_key, expect_peer=srv_pub)
        time.sleep(0.15)
        assert any(t["event_type"] == "awport_crypto_auth_failure" for t in threats)

        # Tampered AES-256-GCM frame fails authentication tag check
        s1, s2 = socket.socketpair()
        res_srv = {}
        threading.Thread(
            target=lambda: res_srv.update({"st": server_handshake(s2, key_path=tmp_path / "srv.pem")}),
            daemon=True,
        ).start()
        client_handshake(s1, key_path=tmp_path / "cli.pem", expect_peer=srv_pub)
        time.sleep(0.1)
        # Send valid header with corrupted ciphertext bytes
        s1.sendall((20).to_bytes(4, "big") + b"\x00" * 20)
        with pytest.raises(CryptoError):
            res_srv["st"].recv_chunk()
        s1.close()
        s2.close()
    finally:
        mgr_cli.shutdown()
        mgr_srv.shutdown()
        tcp_up.close()
        fw_srv.shutdown()
        fw_srv.server_close()


def test_control_server_http_api_and_duration_parser(tmp_path):
    assert parse_duration("30m") == 1800.0
    assert parse_duration("2h") == 7200.0
    assert parse_duration("0") == 0.0

    store = LeaseStore(tmp_path / "d", key_path=tmp_path / "d.pem")
    gate = FirewallGate(awwall_policy=awwall.Policy([]), firewall_url="", strict_egress=False)
    mgr = PortManager(store, gate)
    srv = create_control_server(mgr, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Egress to external host denied with 403
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/open",
            data=json.dumps({"target_host": "8.8.8.8", "target_port": 53}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=3)
        assert exc.value.code == 403

        # Health endpoint works
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as r:
            h = json.loads(r.read().decode())
            assert h["ok"] is True and h["pubkey"]
    finally:
        srv.shutdown()
        srv.server_close()
        mgr.shutdown()
