"""Dual-layer firewall integration: awwall (outbound egress) + AitherFirewall :8213 (stateful ingress)."""
from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import awwall

DEFAULT_FIREWALL_URL = "http://127.0.0.1:8213"

# Private/mesh CIDRs trusted for intra-mesh forwarding unless strict_egress=True
_MESH_AND_LOCAL_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.77.0.0/16"),     # AitherMesh WireGuard overlay
    ipaddress.ip_network("100.64.0.0/10"),    # Headscale / Tailscale CGNAT overlay
    ipaddress.ip_network("10.88.0.0/16"),     # Podman default bridge
    ipaddress.ip_network("10.89.0.0/16"),     # Podman aither-network
)


def is_local_or_mesh_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return any(ip in net for net in _MESH_AND_LOCAL_NETS)
    except ValueError:
        return False


def load_awwall_policy(path: Optional[Path] = None) -> awwall.Policy:
    """Load an awwall policy file safely (missing file = empty policy = deny-all)."""
    p = Path(path) if path is not None else Path(
        os.getenv("AWPORT_AWWALL_POLICY") or (Path.home() / ".awwall" / "policy.json")
    )
    if not p.exists():
        return awwall.Policy([])
    data = json.loads(p.read_text(encoding="utf-8"))
    return awwall.Policy.from_dict(data)


@dataclass
class FirewallVerdict:
    allowed: bool
    layer: str              # awwall | remote-firewall | mesh-implicit
    verdict: str            # allowed | denied | rate_limited | blocklisted | geo_blocked | unreachable
    reason: str = ""
    rule_name: str = ""
    zone: str = "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class FirewallGate:
    """Composes ``awwall`` (egress allowlist) and ``AitherFirewall`` (stateful ingress + threat reports)."""

    def __init__(
        self,
        *,
        awwall_policy: Optional[awwall.Policy] = None,
        awwall_policy_path: Optional[Path] = None,
        firewall_url: Optional[str] = None,
        strict_egress: bool = False,
        strict_firewall: bool = False,
        timeout_s: float = 2.0,
    ) -> None:
        self.policy_path = awwall_policy_path
        self.policy = awwall_policy if awwall_policy is not None else load_awwall_policy(awwall_policy_path)
        env_url = (os.getenv("AWPORT_FIREWALL_URL") or DEFAULT_FIREWALL_URL).strip().rstrip("/")
        self.firewall_url = (firewall_url if firewall_url is not None else env_url).rstrip("/")
        self.strict_egress = strict_egress
        self.strict_firewall = strict_firewall
        self.timeout_s = timeout_s

    def check_egress(self, target_host: str, target_port: int = 0) -> FirewallVerdict:
        """Gate outbound forwarding targets with ``awwall`` (fails closed for non-mesh hosts)."""
        host = (target_host or "").strip()
        if not host:
            return FirewallVerdict(False, "awwall", "denied", reason="empty target host")

        ok, rule = self.policy.check(host)
        if ok and rule is not None:
            return FirewallVerdict(
                allowed=True,
                layer="awwall",
                verdict="allowed",
                rule_name=f"{rule.rule_type}:{rule.pattern}",
                reason=rule.description or "matched awwall allow rule",
            )

        # In non-strict mode, loopback & AitherMesh (10.77.0.0/16, 100.64.0.0/10, podman) are allowed
        if not self.strict_egress and is_local_or_mesh_host(host):
            return FirewallVerdict(
                allowed=True,
                layer="mesh-implicit",
                verdict="allowed",
                rule_name="local-or-aithermesh",
                zone="mesh",
                reason=f"{host} is within loopback/AitherMesh overlay (pass --strict-egress to require explicit awwall rule)",
            )

        if not self.policy.rules:
            reason = f"awwall policy is empty (default deny) for {host}:{target_port}"
        else:
            reason = f"no awwall rule matched {host} (checked {len(self.policy.rules)} rule(s))"
        return FirewallVerdict(False, "awwall", "denied", reason=reason)

    def _post_fw(self, path: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not self.firewall_url:
            return None
        req = urllib.request.Request(
            f"{self.firewall_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as r:
            return json.loads(r.read().decode("utf-8") or "{}")

    def _get_fw(self, path: str) -> Optional[Dict[str, Any]]:
        if not self.firewall_url:
            return None
        req = urllib.request.Request(f"{self.firewall_url}{path}", method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout_s) as r:
            return json.loads(r.read().decode("utf-8") or "{}")

    def check_inbound(self, source_ip: str, dest_port: int, path: str = "/awport") -> FirewallVerdict:
        """Gate inbound peer connections through AitherFirewall (:8213) when live."""
        if not self.firewall_url:
            if self.strict_firewall:
                return FirewallVerdict(False, "remote-firewall", "unreachable", reason="firewall URL unset in strict mode")
            return FirewallVerdict(True, "awwall-standalone", "allowed", reason="AitherFirewall disabled")

        try:
            doc = self._post_fw(
                "/firewall/evaluate",
                {"source_ip": source_ip, "dest_port": int(dest_port), "path": path},
            ) or {}
            verdict = str(doc.get("verdict") or "denied").lower()
            allowed = verdict == "allowed"
            return FirewallVerdict(
                allowed=allowed,
                layer="remote-firewall",
                verdict=verdict,
                rule_name=str(doc.get("rule_name") or ""),
                zone=str(doc.get("zone") or "unknown"),
                reason=str(doc.get("reason") or ("allowed by AitherFirewall" if allowed else "blocked by AitherFirewall")),
            )
        except Exception as exc:  # noqa: BLE001
            if self.strict_firewall:
                return FirewallVerdict(
                    allowed=False,
                    layer="remote-firewall",
                    verdict="unreachable",
                    reason=f"AitherFirewall unreachable in strict mode ({type(exc).__name__})",
                )
            return FirewallVerdict(
                allowed=True,
                layer="awwall-standalone",
                verdict="allowed",
                zone="mesh" if is_local_or_mesh_host(source_ip) else "external",
                reason=f"AitherFirewall offline ({type(exc).__name__}); standalone mode active",
            )

    def zone_lookup(self, ip: str) -> Dict[str, Any]:
        try:
            doc = self._post_fw("/firewall/zone/lookup", {"ip": ip})
            if doc is not None:
                return {"reachable": True, **doc}
        except Exception:  # noqa: BLE001
            pass
        return {
            "reachable": False,
            "ip": ip,
            "zone": "mesh" if is_local_or_mesh_host(ip) else "external",
        }

    def report_threat(
        self,
        source_ip: str,
        event_type: str,
        description: str,
        *,
        severity: str = "high",
        auto_block: bool = False,
        duration_minutes: int = 60,
        data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Report auth/crypto/abuse violations back to AitherFirewall POST /firewall/threat-report."""
        if not self.firewall_url or not source_ip:
            return {"reported": False, "reason": "disabled_or_no_ip"}
        payload = {
            "source": "awport",
            "source_ip": source_ip,
            "event_type": event_type,
            "severity": severity,
            "description": description,
            "auto_block": auto_block,
            "duration_minutes": duration_minutes,
            "data": data or {},
        }
        try:
            doc = self._post_fw("/firewall/threat-report", payload) or {}
            return {"reported": True, **doc}
        except Exception as exc:  # noqa: BLE001
            return {"reported": False, "error": type(exc).__name__}

    def status(self) -> Dict[str, Any]:
        fw_online = False
        fw_detail: Dict[str, Any] = {}
        try:
            fw_detail = self._get_fw("/health") or {}
            fw_online = True
        except Exception:  # noqa: BLE001
            fw_online = False
        return {
            "awwall_rules": len(self.policy.rules),
            "strict_egress": self.strict_egress,
            "aither_firewall_url": self.firewall_url,
            "aither_firewall_online": fw_online,
            "aither_firewall_health": fw_detail if fw_online else None,
            "strict_firewall": self.strict_firewall,
        }

    def emit_iptables_for_leases(self, leases: List[Dict[str, Any]]) -> str:
        """Emit an iptables script combining awwall egress rules + active awport lease ports."""
        import re

        lines = [
            "#!/bin/sh",
            "# Generated by awport + awwall — active leased port forwards",
            "set -e",
            "",
        ]
        for lease in leases:
            if not isinstance(lease, dict) or lease.get("revoked"):
                continue
            proto = str(lease.get("proto") or "tcp").strip().lower()
            if proto not in ("tcp", "udp"):
                continue
            try:
                port = int(lease.get("listen_port") or 0)
            except (TypeError, ValueError):
                continue
            if not (1 <= port <= 65535):
                continue
            scope = re.sub(r"[^A-Za-z0-9_.-]", "_", str(lease.get("scope") or "local"))
            lid = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(lease.get("lease_id") or ""))
            if scope == "mesh":
                lines.append(f"# lease {lid} (mesh-only)")
                lines.append(f"iptables -A INPUT -s 10.77.0.0/16 -p {proto} --dport {port} -j ACCEPT")
                lines.append(f"iptables -A INPUT -s 100.64.0.0/10 -p {proto} --dport {port} -j ACCEPT")
                lines.append(f"iptables -A INPUT -p {proto} --dport {port} -j DROP")
            elif scope == "local":
                lines.append(f"# lease {lid} (loopback-only)")
                lines.append(f"iptables -A INPUT -i lo -p {proto} --dport {port} -j ACCEPT")
                lines.append(f"iptables -A INPUT -p {proto} --dport {port} -j DROP")
            else:
                lines.append(f"# lease {lid} ({scope})")
                lines.append(f"iptables -A INPUT -p {proto} --dport {port} -j ACCEPT")
        lines.append("")
        lines.append(self.policy.to_iptables_format().rstrip())
        return "\n".join(lines) + "\n"
