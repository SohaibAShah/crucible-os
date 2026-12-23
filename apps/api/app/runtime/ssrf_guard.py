"""SSRF egress guard blocking private, loopback, link-local, and metadata IPs."""

import ipaddress
import re
import socket
import unicodedata
from urllib.parse import urlparse

from app.schemas import NetworkEgressRule


class SsrfGuardViolation(Exception):
    """Raised when an outbound URL violates scheme, IP, or domain policy."""


_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_LEGACY_IPV4_RE = re.compile(r"(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+)){0,3}", re.IGNORECASE)
_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".intranet", ".lan", ".corp", ".home.arpa")
# Public wildcard-DNS services that resolve to whatever IP is embedded in the name (or loopback).
_WILDCARD_DNS = ("nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me")


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        embedded = ip_obj.ipv4_mapped or ip_obj.sixtofour
        if embedded is None and ip_obj in _NAT64_PREFIX:
            embedded = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        if embedded is not None:
            return _is_forbidden_ip(embedded)
    return (
        not ip_obj.is_global
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _parse_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse canonical IPs plus the decimal/hex/octal/short IPv4 forms HTTP clients accept."""
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        pass
    if _LEGACY_IPV4_RE.fullmatch(hostname):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(hostname))
        except OSError as exc:
            raise SsrfGuardViolation(f"Malformed numeric host '{hostname}' blocked.") from exc
    return None


def validate_outbound_url(url: str, *, rule: NetworkEgressRule, resolve_dns: bool = False) -> str:
    """Validate URL scheme, host/IP, domain allowlist, and optional DNS resolution.

    Without ``resolve_dns`` a public name that resolves to a private address is not detected,
    so callers performing real egress without a domain allowlist should enable it.
    """
    if url != url.strip():
        raise SsrfGuardViolation("URL has leading or trailing whitespace.")
    raw = (url or "").strip()
    if re.search(r"[\s\\\x00-\x1f]", raw):
        raise SsrfGuardViolation("URL contains whitespace, control characters, or backslashes.")
    try:
        parsed = urlparse(raw)
        port = parsed.port
        hostname = parsed.hostname or ""
    except ValueError as exc:
        raise SsrfGuardViolation(f"Malformed URL: {exc}") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in [s.lower() for s in rule.allowed_schemes]:
        raise SsrfGuardViolation(f"Scheme '{scheme}' blocked; allowed schemes: {rule.allowed_schemes}")
    if parsed.username is not None or parsed.password is not None:
        raise SsrfGuardViolation("Credentials in URL are not allowed.")

    hostname = unicodedata.normalize("NFKC", hostname).replace("\u3002", ".").lower().rstrip(".")
    if not hostname or "%" in hostname:
        raise SsrfGuardViolation("URL missing valid hostname.")

    if rule.block_private_ips:
        ip_obj = _parse_ip(hostname)
        if ip_obj is not None:
            if _is_forbidden_ip(ip_obj):
                raise SsrfGuardViolation(f"Forbidden internal/metadata IP '{hostname}' blocked.")
        elif "." not in hostname or hostname.endswith(_INTERNAL_SUFFIXES):
            raise SsrfGuardViolation(f"Internal hostname '{hostname}' blocked.")
        elif any(hostname == d or hostname.endswith("." + d) for d in _WILDCARD_DNS):
            raise SsrfGuardViolation(f"Wildcard-DNS hostname '{hostname}' blocked.")

    if rule.allowed_domains:
        if not any(hostname == d.lower() or hostname.endswith("." + d.lower()) for d in rule.allowed_domains):
            raise SsrfGuardViolation(
                f"Domain '{hostname}' not in allowed_domains {rule.allowed_domains}."
            )

    if resolve_dns and rule.block_private_ips:
        try:
            infos = socket.getaddrinfo(hostname, port or 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SsrfGuardViolation(f"DNS resolution failed for '{hostname}': {exc}") from exc
        for info in infos:
            ip_str = info[4][0]
            if _is_forbidden_ip(ipaddress.ip_address(ip_str)):
                raise SsrfGuardViolation(
                    f"Resolved IP '{ip_str}' for '{hostname}' is private/link-local."
                )

    return url
