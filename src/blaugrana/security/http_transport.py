"""Phase 2A: offline-tested, IPv4-only gallery HTML transport prototype.
Public entry point is disabled by policy. Not a production network boundary.
No external libraries, cookies, proxies, redirects, file writes, or image decoding.
"""
from contextlib import ExitStack
from dataclasses import dataclass, field
import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

from . import policy
from .url_policy import PolicyViolation, validate_gallery_url, validate_resolved_ip


class TransportError(RuntimeError):
    """Rejected response or transport failure; do not retry automatically."""


@dataclass(slots=True)
class RunBudget:
    """One instance per run; deliberately single-threaded. Counts body bytes only."""
    deadline: float = field(default_factory=lambda: time.monotonic() + policy.LIMITS.max_run_seconds)
    requests: int = 0
    body_bytes: int = 0

    def remaining_time(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TransportError('Run deadline exceeded')
        return remaining

    def begin(self):
        self.remaining_time()
        if self.requests >= policy.LIMITS.max_requests_per_run:
            raise TransportError('Request budget exhausted')
        if self.body_bytes >= policy.LIMITS.max_total_download_bytes:
            raise TransportError('Body budget exhausted')
        self.requests += 1

    def charge(self, count):
        self.body_bytes += count
        if self.body_bytes > policy.LIMITS.max_total_download_bytes:
            raise TransportError('Body budget exceeded')


def _resolve_ipv4():
    # Use only IPv4 for this milestone. Reject the entire answer set if any
    # returned IPv4 destination is invalid or non-public. No second resolution.
    answers = socket.getaddrinfo(policy.GALLERY_HOST, 443, socket.AF_INET,
                                 socket.SOCK_STREAM, socket.IPPROTO_TCP)
    if not answers or len(answers) > 64:
        raise PolicyViolation('Invalid DNS answer count')
    approved = []
    for family, kind, proto, _, addr in answers:
        if (family, kind, proto) != (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP):
            raise PolicyViolation('Unexpected address family or protocol')
        if len(addr) != 2 or addr[1] != 443:
            raise PolicyViolation('Unexpected endpoint')
        ip = validate_resolved_ip(addr[0])
        if not isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address):
            raise PolicyViolation('IPv4 address required')
        if ip not in approved:
            approved.append(ip)
    return approved[0]  # no retries or fallback destinations yet


def _timeout(budget, request_deadline):
    left = min(budget.remaining_time(), request_deadline - time.monotonic())
    if left <= 0:
        raise TransportError('Request deadline exceeded')
    return min(5.0, left)


def _single_header(response, name):
    values = response.headers.get_all(name, [])
    if len(values) > 1:
        raise TransportError(f'Duplicate {name} header')
    return values[0].strip() if values else None


def _read_html(response, connection, budget, request_deadline):
    if response.status != 200:
        raise TransportError(f'Unexpected HTTP status {response.status}; no redirects or retries')
    if response.headers.defects:
        raise TransportError('Malformed response headers')
    content_type = _single_header(response, 'Content-Type')
    if not content_type or content_type.split(';', 1)[0].strip().lower() != 'text/html':
        raise TransportError('Only text/html accepted in Phase 2A')
    encoding = _single_header(response, 'Content-Encoding')
    if encoding is not None and encoding.lower() != 'identity':
        raise TransportError('Compressed or unknown content encoding rejected')
    length = _single_header(response, 'Content-Length')
    transfer = _single_header(response, 'Transfer-Encoding')
    # Initially accept explicit Content-Length only. Chunked support will need
    # additional framing/trailer tests; close-delimited bodies are also rejected.
    if transfer is not None or length is None or not re.fullmatch(r'[0-9]{1,10}', length):
        raise TransportError('Explicit unambiguous Content-Length required')
    expected = int(length)
    if not 0 < expected <= policy.LIMITS.max_html_bytes:
        raise TransportError('Invalid or oversized HTML body')
    if expected > policy.LIMITS.max_total_download_bytes - budget.body_bytes:
        raise TransportError('Body would exceed remaining run budget')
    body = bytearray()
    while len(body) < expected:
        connection.settimeout(_timeout(budget, request_deadline))
        chunk = response.read1(min(65536, expected - len(body)))
        if not chunk:
            raise TransportError('Truncated response body')
        budget.charge(len(chunk))
        body.extend(chunk)
    _timeout(budget, request_deadline)
    if len(body) != expected:
        raise TransportError('Unexpected body length')
    return bytes(body)


def _fetch_gallery(url, budget):
    """Internal prototype. Tests replace DNS, sockets and TLS with offline fakes.
    Do not call directly in production; process-level deadlines are not integrated.
    """
    validate_gallery_url(url)
    budget.begin()
    deadline = time.monotonic() + 20.0
    try:
        ip = _resolve_ipv4()
        with ExitStack() as stack:
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            stack.callback(raw.close)
            raw.settimeout(_timeout(budget, deadline))
            raw.connect((ip, 443))  # numeric, previously validated; no hostname lookup
            if raw.getpeername() != (ip, 443):
                raise TransportError('Connected peer does not match approved endpoint')
            raw.settimeout(_timeout(budget, deadline))
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(['http/1.1'])
            if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
                raise TransportError('TLS verification required')
            # Keep original host for SNI AND certificate hostname verification.
            conn = context.wrap_socket(raw, server_hostname=policy.GALLERY_HOST,
                                       suppress_ragged_eofs=False)
            stack.callback(conn.close)
            if conn.getpeername() != (ip, 443):
                raise TransportError('TLS peer does not match approved endpoint')
            if conn.selected_alpn_protocol() not in (None, 'http/1.1'):
                raise TransportError('Unexpected ALPN protocol')
            path = urlsplit(url).path
            request = (f'GET {path} HTTP/1.1\r\nHost: {policy.GALLERY_HOST}\r\n'
                       'User-Agent: BlaugranaAI/0.1\r\nAccept: text/html\r\n'
                       'Accept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii')
            conn.settimeout(_timeout(budget, deadline))
            conn.sendall(request)
            conn.settimeout(_timeout(budget, deadline))
            response = http.client.HTTPResponse(conn, method='GET')
            stack.callback(response.close)
            response.begin()
            return _read_html(response, conn, budget, deadline)
    except (OSError, http.client.HTTPException) as exc:
        raise TransportError(f'Transport failed: {type(exc).__name__}') from exc


def fetch_gallery(url: str, budget: RunBudget) -> bytes:
    """Public entry point; no live I/O while deployment gate is disabled."""
    if not policy.LIVE_NETWORK_ENABLED:
        raise TransportError('Live network disabled by policy')
    return _fetch_gallery(url, budget)
