"""Plane 7 - 100% On-Premise / Air-Gapped Live TLS Probe (`scan --probe host:port`).
Strictly inspects internal/on-premise servers with zero cloud or external network calls."""
import ipaddress
import socket
import ssl

from cryptography import x509

from ..models import Finding
from ..nist import table
from .certs import cert_findings
from .configs import _cipher_algs, static_rsa_suites

NAME = "tls"
_LOCAL_SUFFIXES = (".local", ".internal", ".lan", ".corp", ".intranet", ".home", ".localhost")


def _assert_on_premise_target(host: str, allow_external: bool = False) -> str:
    """Resolve host locally and verify it belongs to private/loopback on-premise space."""
    clean = host.strip().lower()
    if allow_external:
        return host
    if clean == "localhost" or clean.endswith(_LOCAL_SUFFIXES):
        return host
    try:
        ip = ipaddress.ip_address(clean)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return host
        raise PermissionError(f"Blocked external/cloud IP '{host}' in strict on-premise mode")
    except ValueError:
        # Hostname: resolve via local DNS / /etc/hosts only and check resolved IP
        try:
            resolved = socket.gethostbyname(host)
            ip = ipaddress.ip_address(resolved)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return resolved
            raise PermissionError(
                f"Blocked external/cloud domain '{host}' ({resolved}) in strict on-premise mode"
            )
        except socket.gaierror as exc:
            raise ConnectionError(f"Could not resolve internal host '{host}' locally") from exc


def _make_ctx(min_ver=None, max_ver=None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Offline inspection only; no external OCSP/CRL calls
    ctx.minimum_version = min_ver or ssl.TLSVersion.MINIMUM_SUPPORTED
    if max_ver is not None:
        ctx.maximum_version = max_ver
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def _probe_legacy_versions(host: str, port: int, timeout: float) -> list[str]:
    """Check if the internal server still accepts deprecated TLSv1 or TLSv1.1 handshakes."""
    accepted = []
    for ver_enum, label in ((ssl.TLSVersion.TLSv1, "TLSv1"), (ssl.TLSVersion.TLSv1_1, "TLSv1.1")):
        try:
            ctx = _make_ctx(min_ver=ver_enum, max_ver=ver_enum)
            with socket.create_connection((host, port), timeout=min(timeout, 3.0)) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    accepted.append(label)
        except Exception:
            continue
    return accepted


def probe(host: str, port: int, timeout: float = 5.0, allow_external: bool = False) -> list[Finding]:
    _assert_on_premise_target(host, allow_external=allow_external)

    ctx = _make_ctx()
    rel = f"tls://{host}:{port}"
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            proto = ssock.version()
            cipher = ssock.cipher()
            der = ssock.getpeercert(binary_form=True)
            chain = ssock.get_unverified_chain() if hasattr(ssock, "get_unverified_chain") else []

    cipher_name = cipher[0] if cipher else ""
    cipher_bits = cipher[2] if cipher and len(cipher) > 2 else None
    base = {
        "host": host,
        "port": port,
        "protocol": proto,
        "cipher": cipher_name or None,
        "cipher_bits": cipher_bits,
        "chain_length": len(chain) if chain else (1 if der else 0),
        "deployment": "on-premise",
    }

    out: list[Finding] = []
    seen = set()

    def add(f: Finding):
        if f.dedupe_key() not in seen:
            seen.add(f.dedupe_key())
            out.append(f)

    # 1. Offline inspection of Leaf Certificate & Full Certificate Chain
    certs_to_check = list(chain) if chain else ([x509.load_der_x509_certificate(der)] if der else [])
    for idx, cert in enumerate(certs_to_check):
        for f in cert_findings(rel, 0, cert, plane=NAME):
            f.confidence, f.detector = "high", "tls-handshake"
            f.meta.update(base, chain_index=idx, is_leaf=(idx == 0))
            add(f)

    # 2. Check Negotiated & Downgrade Legacy Protocols (TLSv1, TLSv1.1)
    proto_table = table()["protocols"]
    offered_protos = []
    if proto:
        offered_protos.append(proto)
    for leg in _probe_legacy_versions(host, port, timeout):
        if leg not in offered_protos:
            offered_protos.append(leg)

    for p in offered_protos:
        if proto_table.get(p, {}).get("now", "approved") != "approved":
            ev = f"negotiated {p}" if p == proto else f"server accepts legacy downgrade {p}"
            add(Finding(
                NAME, p, rel, 0, evidence=ev, confidence="high",
                detector="tls-handshake", meta={"kind": "protocol", **base}
            ))

    # 3. Weak Ciphers (RC4, DES, 3DES) & Static-RSA Key Transport (HNDL Risk)
    if cipher_name:
        for alg in _cipher_algs(cipher_name):
            add(Finding(
                NAME, alg, rel, 0, evidence=f"negotiated cipher {cipher_name}", confidence="high",
                detector="tls-handshake", meta={"kind": "cipher", **base}
            ))
        if proto != "TLSv1.3" and static_rsa_suites(cipher_name):
            add(Finding(
                NAME, "RSA", rel, 0, mode="key-transport",
                evidence=f"static RSA key-exchange cipher {cipher_name}", confidence="high",
                detector="tls-handshake", meta={"kind": "cipher-kex", "purpose": "key-transport", **base}
            ))
        elif "ECDHE" in cipher_name.upper():
            add(Finding(
                NAME, "ECDH", rel, 0, mode="ephemeral",
                evidence=f"classical ECDHE key exchange ({cipher_name})", confidence="high",
                detector="tls-handshake", meta={"kind": "cipher-kex", "purpose": "key-agreement", **base}
            ))

    return out