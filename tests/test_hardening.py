"""Hardening regression tests for awport.

Covers awtunnel public expose, crypto input checks, UDP caps, iptables
sanitization, and concurrent awdit.
"""
from __future__ import annotations

import json
import socket
import threading
import urllib.error
import urllib.request

import awseal
import awwall
import pytest
from awport.crypto import (
    PROTOCOL_VERSION,
    CryptoError,
    _send_packet,
    canonical_bytes,
    server_handshake,
    verify_lease,
)
from awport.firewall import FirewallGate
from awport.forward import PortManager, create_control_server
from awport.store import LeaseStore


def test_public_scope_uses_real_awtunnel_async_start_and_stop(tmp_path, monkeypatch):
    events = []

    class _FakeTunnel:
        def __init__(self, local_port=0, local_host="127.0.0.1", **_kw):
            events.append(("init", local_host, local_port))
            self.local_port = local_port

        async def start(self):
            events.append(("start", self.local_port))
            return f"https://fake-{self.local_port}.trycloudflare.com"

        async def stop(self):
            events.append(("stop", self.local_port))

    import awtunnel

    monkeypatch.setattr(awtunnel, "AitherTunnel", _FakeTunnel)

    store = LeaseStore(tmp_path / "pub", key_path=tmp_path / "pub.pem")
    gate = FirewallGate(
        awwall_policy=awwall.Policy([awwall.AllowRule("127.0.0.1", "exact")]),
        firewall_url="",
        strict_egress=True,
    )
    mgr = PortManager(store, gate)
    try:
        info = mgr.open_lease(
            mode="expose",
            proto="tcp",
            listen_host="127.0.0.1",
            listen_port=0,
            target_host="127.0.0.1",
            target_port=9999,
            scope="public",
            ttl_s=60,
        )
        assert info["public_url"].startswith("https://fake-")
        assert info["public_url"].endswith(".trycloudflare.com")
        assert any(e[0] == "start" for e in events)
        assert mgr.close_lease(info["lease_id"]) is True
        assert any(e[0] == "stop" for e in events)
    finally:
        mgr.shutdown()


def test_server_handshake_rejects_malformed_x25519_with_crypto_error(tmp_path):
    srv_kp = tmp_path / "srv.pem"
    cli_kp = tmp_path / "cli.pem"
    awseal.keygen(cli_kp)
    cli_priv = awseal.load_private_key(cli_kp)
    cli_pub = awseal.public_key_hex(cli_priv)

    body = {
        "proto": PROTOCOL_VERSION,
        "role": "client",
        "pubkey": cli_pub,
        "x25519": "deadbeef",  # too short (not 32 bytes!)
        "nonce": "00" * 16,
        "target": "t",
    }
    raw = canonical_bytes(body)
    msg = dict(body, sig=cli_priv.sign(raw).hex())

    s1, s2 = socket.socketpair()
    try:
        _send_packet(s1, canonical_bytes(msg))
        with pytest.raises(CryptoError):
            server_handshake(s2, key_path=srv_kp)
    finally:
        s1.close()
        s2.close()


def test_verify_lease_handles_non_dict_cleanly():
    res = verify_lease("not-a-dict")  # type: ignore[arg-type]
    assert res["ok"] is False and res["signature_ok"] is False


def test_udp_forwarder_enforces_max_conns(tmp_path):
    udp_up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_up.bind(("127.0.0.1", 0))
    up_port = udp_up.getsockname()[1]

    def _echo():
        while True:
            try:
                d, a = udp_up.recvfrom(4096)
                udp_up.sendto(b"E:" + d, a)
            except OSError:
                break

    threading.Thread(target=_echo, daemon=True).start()

    store = LeaseStore(tmp_path / "udp", key_path=tmp_path / "udp.pem")
    gate = FirewallGate(
        awwall_policy=awwall.Policy([awwall.AllowRule("127.0.0.1", "exact")]),
        firewall_url="",
        strict_egress=True,
    )
    mgr = PortManager(store, gate)
    try:
        info = mgr.open_lease(
            mode="forward",
            proto="udp",
            listen_host="127.0.0.1",
            listen_port=0,
            target_host="127.0.0.1",
            target_port=up_port,
            max_conns=1,
            ttl_s=60,
        )
        p = int(info["listen"].split(":")[1])
        c1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            c1.settimeout(2.0)
            c1.sendto(b"one", ("127.0.0.1", p))
            assert c1.recvfrom(64)[0] == b"E:one"

            # Second distinct client exceeds max_conns=1 and must be dropped
            c2.settimeout(0.3)
            c2.sendto(b"two", ("127.0.0.1", p))
            with pytest.raises(socket.timeout):
                c2.recvfrom(64)
            stats = mgr.list_active()[0]
            assert stats["active_conns"] == 1
            assert stats["denied_conns"] >= 1
        finally:
            c1.close()
            c2.close()
    finally:
        mgr.shutdown()
        udp_up.close()


def test_emit_iptables_sanitizes_untrusted_fields():
    gate = FirewallGate(awwall_policy=awwall.Policy([]), firewall_url="")
    script = gate.emit_iptables_for_leases([
        {"lease_id": "prt_ok\nrm -rf /", "proto": "tcp", "listen_port": 8080, "scope": "mesh"},
        {
            "lease_id": "prt_badproto",
            "proto": "tcp; rm -rf /",
            "listen_port": 9090,
            "scope": "local",
        },
        {"lease_id": "prt_badport", "proto": "udp", "listen_port": 99999, "scope": "local"},
    ])
    assert "rm -rf" not in script
    assert "9090" not in script
    assert "99999" not in script
    assert "--dport 8080" in script


def test_concurrent_audit_appends_keep_awdit_chain_valid(tmp_path):
    store = LeaseStore(tmp_path / "conc", key_path=tmp_path / "k.pem")
    errors = []

    def _worker(idx: int):
        try:
            for j in range(5):
                store.audit("event", worker=idx, seq=j)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    ver = store.audit_verify()
    assert ver["ok"] is True and ver["code"] == 0 and ver["records"] == 30


def test_control_server_rejects_oversized_and_non_dict_bodies(tmp_path):
    store = LeaseStore(tmp_path / "ctrl", key_path=tmp_path / "c.pem")
    gate = FirewallGate(awwall_policy=awwall.Policy([]), firewall_url="")
    mgr = PortManager(store, gate)
    srv = create_control_server(mgr, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        big = b"{" + b" " * 70000 + b"}"
        req_big = urllib.request.Request(
            f"http://127.0.0.1:{port}/open",
            data=big,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req_big, timeout=3)
        assert exc.value.code == 413

        req_list = urllib.request.Request(
            f"http://127.0.0.1:{port}/open",
            data=json.dumps([1, 2, 3]).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc2:
            urllib.request.urlopen(req_list, timeout=3)
        assert exc2.value.code == 400
    finally:
        srv.shutdown()
        srv.server_close()
        mgr.shutdown()
