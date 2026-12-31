"""awport CLI — leased, firewall-gated, encrypted TCP/UDP port forwarding for AitherMesh & AitherNet."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import awwall

from awport.firewall import FirewallGate
from awport.forward import PortManager, create_control_server
from awport.store import LeaseStore, detect_mesh_ip, parse_duration

DEFAULT_CONTROL_URL = os.getenv("AWPORT_CONTROL_URL", "http://127.0.0.1:47965")


def _parse_host_port(spec: str, default_host: str = "127.0.0.1") -> Tuple[str, int]:
    s = str(spec).strip()
    if ":" in s:
        h, p = s.rsplit(":", 1)
        return (h.strip() or default_host), int(p.strip())
    return default_host, int(s)


def _control_req(method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    url = DEFAULT_CONTROL_URL.rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=4) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", "replace")
        print(err, file=sys.stderr)
        raise SystemExit(1)
    except Exception:  # noqa: BLE001
        return None


def _self_test() -> int:
    """Prove every layer live in an isolated temp dir: awseal, awwall, AitherFirewall, TCP, UDP, encrypted relay, awdit."""
    with tempfile.TemporaryDirectory(prefix="awport-selftest-") as td:
        root = Path(td)
        srv_key = root / "srv.pem"
        cli_key = root / "cli.pem"
        bad_key = root / "bad.pem"

        # 1. Mock AitherFirewall server to prove live HTTP /firewall/evaluate + /firewall/threat-report
        threats = []

        class _MockFW(BaseHTTPRequestHandler):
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
                    out = {"verdict": "allowed", "zone": "mesh", "rule_name": "selftest-allow"}
                elif self.path == "/firewall/threat-report":
                    threats.append(doc)
                    out = {"received": True, "blocked": False}
                else:
                    out = {}
                raw = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        fw_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockFW)
        fw_port = fw_srv.server_address[1]
        threading.Thread(target=fw_srv.serve_forever, daemon=True).start()

        # 2. Local TCP echo server + UDP echo server
        tcp_echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_echo.bind(("127.0.0.1", 0))
        tcp_echo.listen(8)
        tcp_echo_port = tcp_echo.getsockname()[1]

        def _tcp_echo_loop():
            while True:
                try:
                    c, _ = tcp_echo.accept()
                except OSError:
                    break
                data = c.recv(4096)
                if data:
                    c.sendall(b"ECHO:" + data)
                c.close()

        threading.Thread(target=_tcp_echo_loop, daemon=True).start()

        udp_echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_echo.bind(("127.0.0.1", 0))
        udp_echo_port = udp_echo.getsockname()[1]

        def _udp_echo_loop():
            while True:
                try:
                    d, a = udp_echo.recvfrom(4096)
                    udp_echo.sendto(b"UDP:" + d, a)
                except OSError:
                    break

        threading.Thread(target=_udp_echo_loop, daemon=True).start()

        try:
            # 3. Verify awwall fail-closed egress gate
            strict_gate = FirewallGate(
                awwall_policy=awwall.Policy([]),
                firewall_url=f"http://127.0.0.1:{fw_port}",
                strict_egress=True,
                strict_firewall=True,
            )
            assert strict_gate.check_egress("evil.example.com", 443).allowed is False

            gate = FirewallGate(
                awwall_policy=awwall.Policy([awwall.AllowRule("127.0.0.1", "exact", "selftest")]),
                firewall_url=f"http://127.0.0.1:{fw_port}",
                strict_egress=True,
                strict_firewall=True,
            )
            srv_store = LeaseStore(root / "srv_store", key_path=srv_key, notify_awlert=False)
            cli_store = LeaseStore(root / "cli_store", key_path=cli_key, notify_awlert=False)
            srv_pub = srv_store.pubkey_hex()
            cli_pub = cli_store.pubkey_hex()

            mgr_srv = PortManager(srv_store, gate, reaper_interval_s=0.5)
            mgr_cli = PortManager(cli_store, gate, reaper_interval_s=0.5)

            # 4. TCP forward round-trip + awnet verify
            f_tcp = mgr_srv.open_lease(
                mode="forward", proto="tcp",
                listen_host="127.0.0.1", listen_port=0,
                target_host="127.0.0.1", target_port=tcp_echo_port,
            )
            tcp_port = int(f_tcp["listen"].split(":")[1])
            with socket.create_connection(("127.0.0.1", tcp_port), timeout=2.0) as s:
                s.sendall(b"ping-tcp")
                assert s.recv(64) == b"ECHO:ping-tcp"
            checks = mgr_srv.verify_all(f_tcp["lease_id"])
            assert checks[0]["ok"] is True and checks[0]["lease_sig_ok"] is True

            # 5. UDP forward round-trip
            f_udp = mgr_srv.open_lease(
                mode="forward", proto="udp",
                listen_host="127.0.0.1", listen_port=0,
                target_host="127.0.0.1", target_port=udp_echo_port,
            )
            udp_port = int(f_udp["listen"].split(":")[1])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as us:
                us.settimeout(2.0)
                us.sendto(b"ping-udp", ("127.0.0.1", udp_port))
                reply, _ = us.recvfrom(64)
                assert reply == b"UDP:ping-udp"

            # 6. Encrypted AitherNet relay (mutual Ed25519 + X25519 + AES-256-GCM)
            f_rsrv = mgr_srv.open_lease(
                mode="relay-serve", proto="tcp",
                listen_host="127.0.0.1", listen_port=0,
                target_host="127.0.0.1", target_port=tcp_echo_port,
                scope="aithernet",
                allowed_peers=[cli_pub],
            )
            rsrv_port = int(f_rsrv["listen"].split(":")[1])
            f_rcli = mgr_cli.open_lease(
                mode="relay-connect", proto="tcp",
                listen_host="127.0.0.1", listen_port=0,
                target_host="127.0.0.1", target_port=rsrv_port,
                scope="aithernet",
                expect_peer=srv_pub,
            )
            rcli_port = int(f_rcli["listen"].split(":")[1])
            with socket.create_connection(("127.0.0.1", rcli_port), timeout=3.0) as s:
                s.sendall(b"secret-aithernet")
                assert s.recv(64) == b"ECHO:secret-aithernet"

            # 7. Unauthorized peer triggers rejection + AitherFirewall threat-report!
            bad_store = LeaseStore(root / "bad_store", key_path=bad_key, notify_awlert=False)
            bad_store.pubkey_hex()
            from awport.crypto import AuthError, client_handshake

            rejected = False
            with socket.create_connection(("127.0.0.1", rsrv_port), timeout=2.0) as bs:
                try:
                    client_handshake(bs, key_path=bad_key, expect_peer=srv_pub)
                except AuthError:
                    rejected = True
            assert rejected is True
            time.sleep(0.15)
            assert len(threats) >= 1 and threats[-1]["event_type"] == "awport_crypto_auth_failure"

            mgr_cli.shutdown()
            mgr_srv.shutdown()
            ver = srv_store.audit_verify()
            assert ver["ok"] is True

            print(json.dumps({
                "self_test": "PASS",
                "awseal": srv_pub[:16] + "...",
                "awwall_fail_closed": "ok",
                "aither_firewall_gate": "ok",
                "aither_firewall_threat_report": len(threats),
                "tcp_forward": "ok",
                "udp_forward": "ok",
                "encrypted_relay_x25519_aes256gcm": "ok",
                "awnet_verify": "ok",
                "awdit": f"ok ({ver['records']} records)",
            }, indent=2))
            return 0
        finally:
            tcp_echo.close()
            udp_echo.close()
            fw_srv.shutdown()
            fw_srv.server_close()


def _build_runtime(args) -> Tuple[LeaseStore, FirewallGate]:
    store = LeaseStore(
        root=Path(args.dir) if getattr(args, "dir", "") else None,
        notify_awlert=not getattr(args, "no_alerts", False),
    )
    gate = FirewallGate(
        awwall_policy_path=Path(args.awwall_policy) if getattr(args, "awwall_policy", "") else None,
        firewall_url=getattr(args, "firewall_url", None),
        strict_egress=bool(getattr(args, "strict_egress", False)),
        strict_firewall=bool(getattr(args, "strict_firewall", False)),
    )
    return store, gate


def _run_foreground(mgr: PortManager, info: Dict[str, Any]) -> int:
    print(json.dumps(info, indent=2), flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        while not stop.wait(0.5):
            if not mgr.list_active():
                break
    finally:
        mgr.shutdown()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="awport",
        description="Leased, firewall-gated, encrypted TCP/UDP port forwarding for AitherMesh & AitherNet",
    )
    ap.add_argument("--self-test", action="store_true", help="Run full live crypto/firewall/TCP/UDP self-test")
    ap.add_argument("--dir", default="", help="Override state/audit dir (default: /var/lib/aither/awport)")
    ap.add_argument("--awwall-policy", default="", help="Path to awwall policy JSON")
    ap.add_argument("--firewall-url", default=None, help="AitherFirewall URL (default: http://127.0.0.1:8213)")
    ap.add_argument("--strict-egress", action="store_true", help="Require explicit awwall rule even for mesh/local")
    ap.add_argument("--strict-firewall", action="store_true", help="Fail closed if AitherFirewall :8213 is unreachable")
    ap.add_argument("--no-alerts", action="store_true", help="Disable awlert fleet notifications")
    sub = ap.add_subparsers(dest="cmd")

    p_fwd = sub.add_parser("forward", help="Forward local/mesh port to a target host:port")
    p_fwd.add_argument("listen", help="Local listen [host:]port (e.g. 127.0.0.1:11434 or 11434)")
    p_fwd.add_argument("target", help="Target host:port (e.g. 10.77.0.12:11434)")
    p_fwd.add_argument("--proto", choices=("tcp", "udp"), default="tcp")
    p_fwd.add_argument("--scope", choices=("local", "mesh", "aithernet"), default="local")
    p_fwd.add_argument("--ttl", default="2h")
    p_fwd.add_argument("--max-conns", type=int, default=256)
    p_fwd.add_argument("--max-bytes", type=int, default=0)
    p_fwd.add_argument("--foreground", action="store_true", help="Run directly instead of delegating to awport daemon")

    p_exp = sub.add_parser("expose", help="Expose a local service port onto mesh (10.77/100.64) or public (awtunnel)")
    p_exp.add_argument("target_port", type=int, help="Local service port to expose")
    p_exp.add_argument("--scope", choices=("mesh", "local", "public"), default="mesh")
    p_exp.add_argument("--listen-port", type=int, default=0, help="Listen port (default: same as target_port)")
    p_exp.add_argument("--proto", choices=("tcp", "udp"), default="tcp")
    p_exp.add_argument("--ttl", default="1h")
    p_exp.add_argument("--foreground", action="store_true")

    p_rsrv = sub.add_parser("relay-serve", help="Serve an encrypted awport/v1 (X25519+Ed25519+AES-256-GCM) relay")
    p_rsrv.add_argument("listen", help="Relay listen [host:]port (e.g. 0.0.0.0:9443)")
    p_rsrv.add_argument("target", help="Upstream target host:port (e.g. 127.0.0.1:8080)")
    p_rsrv.add_argument("--allow-peer", default="", help="Comma-separated allowed client Ed25519 pubkey hexes")
    p_rsrv.add_argument("--ttl", default="2h")
    p_rsrv.add_argument("--foreground", action="store_true")

    p_rcli = sub.add_parser("relay-connect", help="Connect locally to an encrypted awport/v1 relay server")
    p_rcli.add_argument("listen", help="Local listen [host:]port (e.g. 127.0.0.1:8080)")
    p_rcli.add_argument("relay", help="Remote relay host:port")
    p_rcli.add_argument("--expect-peer", default="", help="Pinned server Ed25519 pubkey hex")
    p_rcli.add_argument("--ttl", default="2h")
    p_rcli.add_argument("--foreground", action="store_true")

    p_d = sub.add_parser("daemon", help="Run persistent awport lease daemon + localhost control API")
    p_d.add_argument("--host", default="127.0.0.1")
    p_d.add_argument("--port", type=int, default=47965)

    sub.add_parser("ls", help="List active port leases")
    p_ver = sub.add_parser("verify", help="Verify listener, awnet upstream reachability, and Ed25519 lease sigs")
    p_ver.add_argument("lease_id", nargs="?", default="")

    p_cls = sub.add_parser("close", help="Close/revoke an active port lease")
    p_cls.add_argument("lease_id")

    sub.add_parser("audit-verify", help="Verify awdit hash chain (0 ok / 1 tampered / 2 missing)")
    sub.add_parser("firewall-status", help="Show awwall + AitherFirewall (:8213) status")
    sub.add_parser("firewall-rules", help="Emit iptables rules for active leases + awwall policy")
    sub.add_parser("mesh-ip", help="Print detected AitherMesh/Headscale overlay IP and node pubkey")

    args = ap.parse_args(argv)
    if args.self_test:
        return _self_test()

    if args.cmd == "mesh-ip":
        store, _ = _build_runtime(args)
        print(json.dumps({"mesh_ip": detect_mesh_ip(), "awseal_pubkey": store.pubkey_hex()}, indent=2))
        return 0

    if args.cmd == "audit-verify":
        store, _ = _build_runtime(args)
        res = store.audit_verify()
        print(json.dumps(res, indent=2))
        return int(res["code"])

    if args.cmd == "firewall-status":
        _, gate = _build_runtime(args)
        print(json.dumps(gate.status(), indent=2))
        return 0

    if args.cmd == "firewall-rules":
        store, gate = _build_runtime(args)
        leases = [lease.to_dict() for lease in store.list_leases()]
        sys.stdout.write(gate.emit_iptables_for_leases(leases))
        return 0

    if args.cmd == "daemon":
        store, gate = _build_runtime(args)
        mgr = PortManager(store, gate)
        srv = create_control_server(mgr, host=args.host, port=args.port)
        print(
            f"[awport] daemon listening on http://{args.host}:{args.port} "
            f"(mesh_ip={detect_mesh_ip() or 'none'}, key={store.pubkey_hex()[:12]}...)",
            flush=True,
        )
        stop_ev = threading.Event()
        signal.signal(signal.SIGINT, lambda *_: stop_ev.set())
        signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            while not stop_ev.wait(0.5):
                pass
        finally:
            srv.shutdown()
            srv.server_close()
            mgr.shutdown()
        return 0

    if args.cmd == "ls":
        remote = _control_req("GET", "/leases")
        if remote is not None:
            print(json.dumps(remote, indent=2))
            return 0
        store, _ = _build_runtime(args)
        payload = {
            "leases": [lease.to_dict() for lease in store.list_leases()],
            "daemon_online": False,
        }
        print(json.dumps(payload, indent=2))
        return 0

    if args.cmd == "verify":
        q = f"/verify?id={args.lease_id}" if args.lease_id else "/verify"
        remote = _control_req("GET", q)
        if remote is not None:
            print(json.dumps(remote, indent=2))
            ok = all(c.get("ok") and c.get("lease_sig_ok") for c in remote.get("checks", []))
            return 0 if ok else 1
        print(json.dumps({"error": "awport daemon is not running; start with `awport daemon` or `systemctl start aither-awport`"}), file=sys.stderr)
        return 2

    if args.cmd == "close":
        remote = _control_req("POST", "/close", {"lease_id": args.lease_id})
        if remote is not None:
            print(json.dumps(remote, indent=2))
            return 0 if remote.get("closed") else 1
        store, _ = _build_runtime(args)
        ok = store.remove_lease(args.lease_id)
        print(json.dumps({"closed": ok}))
        return 0 if ok else 1

    if args.cmd in ("forward", "expose", "relay-serve", "relay-connect"):
        if args.cmd == "forward":
            lh, lp = _parse_host_port(args.listen, "127.0.0.1")
            th, tp = _parse_host_port(args.target)
            req_doc = {
                "mode": "forward", "proto": args.proto, "scope": args.scope,
                "listen_host": lh, "listen_port": lp, "target_host": th, "target_port": tp,
                "ttl": args.ttl, "max_conns": args.max_conns, "max_bytes": args.max_bytes,
            }
        elif args.cmd == "expose":
            if args.scope == "mesh":
                mip = detect_mesh_ip()
                if not mip:
                    print("error: no AitherMesh/Headscale IP detected (set AWPORT_MESH_IP)", file=sys.stderr)
                    return 2
                lh = mip
            else:
                lh = "127.0.0.1"
            lp = args.listen_port if args.listen_port > 0 else args.target_port
            req_doc = {
                "mode": "expose", "proto": args.proto, "scope": args.scope,
                "listen_host": lh, "listen_port": lp, "target_host": "127.0.0.1", "target_port": args.target_port,
                "ttl": args.ttl,
            }
        elif args.cmd == "relay-serve":
            lh, lp = _parse_host_port(args.listen, "0.0.0.0")
            th, tp = _parse_host_port(args.target)
            peers = [p.strip() for p in args.allow_peer.split(",") if p.strip()]
            req_doc = {
                "mode": "relay-serve", "proto": "tcp", "scope": "aithernet",
                "listen_host": lh, "listen_port": lp, "target_host": th, "target_port": tp,
                "ttl": args.ttl, "allowed_peers": peers,
            }
        else:
            lh, lp = _parse_host_port(args.listen, "127.0.0.1")
            th, tp = _parse_host_port(args.relay)
            req_doc = {
                "mode": "relay-connect", "proto": "tcp", "scope": "aithernet",
                "listen_host": lh, "listen_port": lp, "target_host": th, "target_port": tp,
                "ttl": args.ttl, "expect_peer": args.expect_peer,
            }

        if not args.foreground:
            remote = _control_req("POST", "/open", req_doc)
            if remote is not None:
                print(json.dumps(remote, indent=2))
                return 0

        store, gate = _build_runtime(args)
        mgr = PortManager(store, gate)
        try:
            info = mgr.open_lease(
                mode=req_doc["mode"],
                proto=req_doc["proto"],
                listen_host=req_doc["listen_host"],
                listen_port=req_doc["listen_port"],
                target_host=req_doc["target_host"],
                target_port=req_doc["target_port"],
                scope=req_doc["scope"],
                ttl_s=parse_duration(req_doc["ttl"]),
                max_conns=req_doc.get("max_conns", 256),
                max_bytes=req_doc.get("max_bytes", 0),
                allowed_peers=req_doc.get("allowed_peers"),
                expect_peer=req_doc.get("expect_peer", ""),
            )
        except PermissionError as exc:
            print(f"DENIED: {exc}", file=sys.stderr)
            mgr.shutdown()
            return 1
        return _run_foreground(mgr, info)

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
