"""awport: leased, firewall-gated, encrypted TCP/UDP port forwarding for AitherMesh & AitherNet."""
from __future__ import annotations

from awport.crypto import (
    PROTOCOL_VERSION,
    EncryptedStream,
    client_handshake,
    ensure_seal_key,
    server_handshake,
    sign_lease,
    verify_lease,
)
from awport.firewall import FirewallGate, FirewallVerdict
from awport.forward import (
    EncryptedRelayClient,
    EncryptedRelayServer,
    PortManager,
    TcpForwarder,
    UdpForwarder,
)
from awport.store import (
    LeaseStore,
    PortLease,
    detect_mesh_ip,
    parse_duration,
    verify_forward,
)

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "PROTOCOL_VERSION",
    "EncryptedStream",
    "client_handshake",
    "server_handshake",
    "ensure_seal_key",
    "sign_lease",
    "verify_lease",
    "FirewallGate",
    "FirewallVerdict",
    "PortLease",
    "LeaseStore",
    "detect_mesh_ip",
    "parse_duration",
    "verify_forward",
    "TcpForwarder",
    "UdpForwarder",
    "EncryptedRelayServer",
    "EncryptedRelayClient",
    "PortManager",
]
