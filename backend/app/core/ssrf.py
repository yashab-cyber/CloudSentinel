"""SSRF protection and safe outbound HTTP client utilities."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

import httpx

from app.core.config import get_settings

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL resolves to a forbidden network or scheme."""


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip in _METADATA_IPS:
        return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    # IPv4-mapped IPv6 check (e.g., ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_forbidden_ip(ip.ipv4_mapped)
    return False


def validate_outbound_url(
    url: str,
    *,
    allow_http: bool = True,
    allowed_domains: set[str] | None = None,
    allow_private: bool | None = None,
) -> str:
    """Validate an outbound URL against scheme, hostname, domain allowlist, and IP SSRF rules."""
    if not url or len(url) > 2048:
        raise SSRFBlockedError("URL is empty or exceeds maximum length")

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if scheme not in allowed_schemes:
        raise SSRFBlockedError(f"Forbidden URL scheme: {scheme or 'none'}")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are forbidden")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError("URL missing hostname")

    if allowed_domains is not None:
        if not any(
            hostname == dom or hostname.endswith(f".{dom}")
            for dom in allowed_domains
        ):
            raise SSRFBlockedError(
                f"Hostname '{hostname}' is not in the provider allowlist"
            )

    cfg = get_settings()
    permit_private = cfg.allow_private_webhook_urls if allow_private is None else allow_private

    if not permit_private:
        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
            raise SSRFBlockedError(f"Blocked internal hostname: {hostname}")

        # Check literal IP first
        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            if _is_forbidden_ip(literal_ip):
                raise SSRFBlockedError(f"Forbidden target IP address: {literal_ip}")
        else:
            port = parsed.port or (443 if scheme == "https" else 80)
            try:
                infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise SSRFBlockedError(f"Could not resolve hostname '{hostname}': {exc}") from exc

            if not infos:
                raise SSRFBlockedError(f"Hostname '{hostname}' did not resolve to any address")

            for info in infos:
                sockaddr = info[4]
                ip_str = sockaddr[0].split("%")[0]
                ip_obj = ipaddress.ip_address(ip_str)
                if _is_forbidden_ip(ip_obj):
                    raise SSRFBlockedError(
                        f"Hostname '{hostname}' resolved to forbidden IP {ip_obj}"
                    )

    return url.strip()


async def safe_http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict | list | None = None,
    data: dict | str | bytes | None = None,
    params: dict | None = None,
    timeout: float = 10.0,
    allow_http: bool = True,
    allowed_domains: set[str] | None = None,
    allow_private: bool | None = None,
) -> httpx.Response:
    """Execute an SSRF-validated outbound HTTP request with redirects disabled."""
    validated_url = validate_outbound_url(
        url,
        allow_http=allow_http,
        allowed_domains=allowed_domains,
        allow_private=allow_private,
    )
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
    ) as client:
        return await client.request(
            method=method.upper(),
            url=validated_url,
            headers=headers,
            json=json_body,
            data=data,
            params=params,
        )
