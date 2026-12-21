"""SSRF egress guard blocking private, loopback, link-local, and metadata IPs."""

import ipaddress
import socket
from urllib.parse import urlparse

from app.schemas import NetworkEgressRule


class SsrfGuardViolation(Exception):
    """Raised when an outbound URL violates scheme, IP, or domain policy."""


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_outbound_url(url: str, *, rule: NetworkEgressRule, resolve_dns: bool = False) -> str:
    """Validate URL scheme, literal IP, domain allowlist, and optional DNS resolution."""
    parsed = urlparse((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in [s.lower() for s in rule.allowed_schemes]:
        raise SsrfGuardViolation(f"Scheme '{scheme}' blocked; allowed schemes: {rule.allowed_schemes}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SsrfGuardViolation("URL missing valid hostname.")

    if hostname in ("localhost", "ip6-localhost"):
        raise SsrfGuardViolation(f"Loopback hostname '{hostname}' blocked.")

    # Check literal IPv4 / IPv6
    if rule.block_private_ips:
        try:
            ip_obj = ipaddress.ip_address(hostname)
            if _is_forbidden_ip(ip_obj):
                raise SsrfGuardViolation(f"Forbidden internal/metadata IP '{hostname}' blocked.")
        except ValueError:
            pass

    if rule.allowed_domains:
        if not any(hostname == d.lower() or hostname.endswith("." + d.lower()) for d in rule.allowed_domains):
            raise SsrfGuardViolation(
                f"Domain '{hostname}' not in allowed_domains {rule.allowed_domains}."
            )

    if resolve_dns and rule.block_private_ips:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SsrfGuardViolation(f"DNS resolution failed for '{hostname}': {exc}") from exc
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if _is_forbidden_ip(ip_obj):
                raise SsrfGuardViolation(
                    f"Resolved IP '{ip_str}' for '{hostname}' is private/link-local."
                )

    return url
