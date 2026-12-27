"""Live TLS probe authorisation (docs/MOX_V2_BUILD_PLAN.md Phase 2; closes audit Major 16).

Loopback and RFC 1918 / RFC 4193 private ranges are allowed by default; link-local / cloud metadata
(169.254.0.0/16, fe80::/10), unspecified (0.0.0.0, ::), multicast, and reserved addresses are always
blocked. Any non-private host needs explicit operator authorisation for the scan. A bare hostname is
never resolved here (that would itself be a quiet DNS lookup) — only a literal IP is trusted as private.
"""
import ipaddress
import os


def normalize_host(host: str) -> str:
    clean = (host or "").strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    return clean.split("%", 1)[0].strip()


def is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Always block metadata/link-local, unspecified, multicast, and reserved addresses."""
    return (
        addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    )


def is_private_host(host: str) -> bool:
    """True for `localhost` and safe literal loopback / RFC 1918 / RFC 4193 private addresses."""
    clean = normalize_host(host)
    if clean.lower() == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False  # a hostname: not resolved, so not trusted as private
    if is_blocked_ip(addr):
        return False
    return addr.is_loopback or addr.is_private


def check(host: str, authorized: bool) -> None:
    """Raise ValueError with a clear reason if `host` is blocked or unauthorised."""
    clean = normalize_host(host)
    if not clean:
        raise ValueError("TLS probe host cannot be empty")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        addr = None
    if addr is not None and is_blocked_ip(addr):
        raise ValueError(f"Probing link-local, metadata, or reserved address '{clean}' is blocked.")
    is_hosted = bool(os.environ.get("PORT") or os.environ.get("MOX_HOSTED"))
    if is_hosted and is_private_host(clean):
        raise ValueError(
            f"Probing private/loopback host '{clean}' is blocked on this hosted prototype.")
    if not is_private_host(clean) and not authorized:
        raise ValueError(
            f'{clean} is not "localhost" or a literal loopback / private (RFC 1918) address; probing it '
            'needs the "I am authorised to probe this host" checkbox for this scan')