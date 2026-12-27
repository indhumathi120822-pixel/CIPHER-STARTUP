"""Plane 7 - 100% On-Premise / Air-Gapped Live TLS Probe (`scan --probe host:port`).
Resolves target once and connects directly to the validated IP to prevent DNS rebinding TOCTOU."""
import ipaddress
import socket
import ssl

from cryptography import x509

from .. import tls_policy
from ..models import Finding
from ..nist import table
from .certs import cert_findings
from .configs import _cipher_algs, static_rsa_suites

NAME = "tls"


def _resolve_and_validate(host: str, port: int, allow_external: bool = False) -> tuple[str, str]:
    """Resolve `host` once (IPv4 & IPv6), validate every returned address against SSRF/air-gap rules,
    and return (validated_ip, clean_hostname) so callers connect directly to the validated IP."""
    clean = tls_policy.normalize_host(host)
    if not clean:
        raise ValueError("TLS probe host cannot be empty")
    if not 1 <= int(port) <= 65535:
        raise ValueError(f"Invalid TLS probe port: {port}")

    try:
        ip = ipaddress.ip_address(clean)
        if tls_policy.is_blocked_ip(ip):
            raise PermissionError(f"Blocked link-local/metadata/reserved IP '{clean}'")
        if not allow_external and not (ip.is_private or ip.is_loopback):
            raise PermissionError(f"Blocked external/cloud IP '{clean}' in strict on-premise mode")
        return str(ip), clean
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(clean, int(port), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConnectionError(f"Could not resolve host '{clean}'") from exc

    if not infos:
        raise ConnectionError(f"No addresses found for host '{clean}'")

    validated_ips: list[str] = []
    for info in infos:
        raw_ip = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            raise PermissionError(f"Unexpected resolved address '{raw_ip}' for '{clean}'")
        if tls_policy.is_blocked_ip(ip):
            raise PermissionError(f"Blocked link-local/metadata/reserved IP '{raw_ip}' for '{clean}'")
        if not allow_external and not (ip.is_private or ip.is_loopback):
            raise PermissionError(
                f"Blocked external/cloud domain '{clean}' ({raw_ip}) in strict on-premise mode"
            )
        validated_ips.append(str(ip))

    return validated_ips[0], clean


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


def _probe_legacy_versions(target_ip: str, port: int, timeout: float, server_hostname: str) -> list[str]:
    """Check if the internal server still accepts deprecated TLSv1 or TLSv1.1 handshakes."""
    accepted = []
    for ver_enum, label in ((ssl.TLSVersion.TLSv1, "TLSv1"), (ssl.TLSVersion.TLSv1_1, "TLSv1.1")):
        try:
            ctx = _make_ctx(min_ver=ver_enum, max_ver=ver_enum)
            with socket.create_connection((target_ip, port), timeout=min(timeout, 3.0)) as sock:
                with ctx.wrap_socket(sock, server_hostname=server_hostname):
                    accepted.append(label)
        except Exception:
            continue
    return accepted


def _parse_chain(chain, leaf_der: bytes | None) -> list[x509.Certificate]:
    parsed: list[x509.Certificate] = []
    for item in chain or []:
        try:
            if isinstance(item, x509.Certificate):
                parsed.append(item)
            elif isinstance(item, (bytes, bytearray)):
                parsed.append(x509.load_der_x509_certificate(bytes(item)))
        except Exception:
            continue
    if not parsed and leaf_der:
        try:
            parsed.append(x509.load_der_x509_certificate(leaf_der))
        except Exception:
            pass
    return parsed


def probe(host: str, port: int, timeout: float = 5.0, allow_external: bool = False) -> list[Finding]:
    port = int(port)
    target_ip, clean_host = _resolve_and_validate(host, port, allow_external=allow_external)

    ctx = _make_ctx()
    display_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    rel = f"tls://{display_host}:{port}"

    with socket.create_connection((target_ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
            proto = ssock.version()
            cipher = ssock.cipher()
            der = ssock.getpeercert(binary_form=True)
            chain = ssock.get_unverified_chain() if hasattr(ssock, "get_unverified_chain") else []

    certs_to_check = _parse_chain(chain, der)
    cipher_name = cipher[0] if cipher else ""
    cipher_bits = cipher[2] if cipher and len(cipher) > 2 else None
    base = {
        "host": clean_host,
        "resolved_ip": target_ip,
        "port": port,
        "protocol": proto,
        "cipher": cipher_name or None,
        "cipher_bits": cipher_bits,
        "chain_length": len(certs_to_check),
        "deployment": "on-premise",
    }

    out: list[Finding] = []
    seen = set()

    def add(f: Finding):
        if f.dedupe_key() not in seen:
            seen.add(f.dedupe_key())
            out.append(f)

    # 1. Offline inspection of Leaf Certificate & Full Certificate Chain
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
    for leg in _probe_legacy_versions(target_ip, port, timeout, server_hostname=clean_host):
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