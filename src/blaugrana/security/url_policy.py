"""Offline lexical allowlist. NOT a complete SSRF-safe HTTP transport."""
import ipaddress
import re
from urllib.parse import urlsplit
from .policy import GALLERY_HOST, GALLERY_ROOT, LIMITS

class PolicyViolation(ValueError):
    """A candidate fails the configured security policy."""

_GALLERY_PATH = re.compile(re.escape(GALLERY_ROOT) + r'(?:/[0-9]{1,12}/[a-z0-9]+(?:-[a-z0-9]+)*)?/?', re.ASCII)


def validate_gallery_url(url: str) -> str:
    """Allow only canonical HTTPS gallery paths, with no DNS or I/O."""
    if not isinstance(url, str) or not 1 <= len(url) <= LIMITS.max_url_chars:
        raise PolicyViolation('Invalid URL type or length')
    # Reject before urlsplit, which normalizes some control characters.
    if not url.isascii() or any(not 33 <= ord(c) <= 126 for c in url):
        raise PolicyViolation('Non-ASCII, whitespace or control characters')
    if any(c in url for c in ('\\', '%', '@', '?', '#')):
        raise PolicyViolation('Ambiguous or unsupported URL syntax')
    if not url.startswith('https://'):
        raise PolicyViolation('HTTPS required')
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise PolicyViolation('Malformed URL') from exc
    # Exact netloc rejects credentials, ports, IP literals and suffix tricks.
    if parts.scheme != 'https' or parts.netloc != GALLERY_HOST:
        raise PolicyViolation('Host not approved')
    if not _GALLERY_PATH.fullmatch(parts.path):
        raise PolicyViolation('Path not approved')
    if parts.query or parts.fragment:
        raise PolicyViolation('Query or fragment not approved')
    return url


def validate_resolved_ip(address: str) -> str:
    """Reject non-public IPs. Future transport must pin the actual connection."""
    if not isinstance(address, str) or '%' in address:
        raise PolicyViolation('Invalid or scoped IP')
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise PolicyViolation('Invalid IP') from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback
            or ip.is_link_local or ip.is_unspecified or ip.is_private
            or getattr(ip, 'is_site_local', False)
            or (isinstance(ip, ipaddress.IPv6Address) and (ip.sixtofour or ip.teredo
                 or ip in ipaddress.ip_network('64:ff9b::/96')
                 or ip in ipaddress.ip_network('64:ff9b:1::/48')))):
        raise PolicyViolation('Address not permitted')
    return str(ip)
