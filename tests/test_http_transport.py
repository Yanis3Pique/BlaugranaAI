import io
import socket
import ssl
import time
import unittest
from unittest.mock import patch

from src.blaugrana.security import http_transport as h
from src.blaugrana.security.policy import GALLERY_URL, GALLERY_HOST, LIMITS
from src.blaugrana.security.url_policy import PolicyViolation

IP = '1.1.1.1'  # synthetic endpoint; never contacted

def answer(ip):
    return (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (ip, 443))


def wire(body=b'abc', headers=None, status='200 OK'):
    if headers is None:
        headers = f'Content-Type: text/html\r\nContent-Length: {len(body)}\r\n'
    return f'HTTP/1.1 {status}\r\n{headers}\r\n'.encode() + body


class FakeSocket:
    def __init__(self, data=b'', peer=None):
        self.data = data
        self.peer = peer
        self.sent = b''
        self.closed = False
    def settimeout(self, value):
        assert 0 < value <= 5
    def connect(self, addr):
        if self.peer is None:
            self.peer = addr
    def getpeername(self):
        return self.peer
    def close(self):
        self.closed = True
    def selected_alpn_protocol(self):
        return 'http/1.1'
    def sendall(self, data):
        self.sent += data
    def makefile(self, mode):
        return io.BytesIO(self.data)


class Tests(unittest.TestCase):
    def setUp(self):
        # Fail safely if the test tries to touch a real socket or resolver.
        self.raw = FakeSocket()
        self.tls = FakeSocket(wire(), (IP, 443))
        self.budget = h.RunBudget()
        self.dns = self.enterContext(patch.object(h.socket, 'getaddrinfo', return_value=[answer(IP)]))
        self.sock = self.enterContext(patch.object(h.socket, 'socket', return_value=self.raw))
        self.ctx = self.enterContext(patch.object(h.ssl, 'create_default_context')).return_value
        self.ctx.check_hostname = True
        self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.ctx.wrap_socket.return_value = self.tls

    def fetch(self):
        return h._fetch_gallery(GALLERY_URL, self.budget)

    def test_live_gate(self):
        with self.assertRaisesRegex(h.TransportError, 'disabled'):
            h.fetch_gallery(GALLERY_URL, self.budget)
        self.dns.assert_not_called(); self.sock.assert_not_called()

    def test_pinned_connection_and_tls_host(self):
        self.assertEqual(self.fetch(), b'abc')
        self.dns.assert_called_once_with(GALLERY_HOST, 443, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        self.assertEqual(self.raw.peer, (IP, 443))
        self.ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname=GALLERY_HOST, suppress_ragged_eofs=False)
        self.assertEqual(self.ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertIn(b'Host: www.fcbarcelona.com\r\n', self.tls.sent)
        self.assertIn(b'Accept-Encoding: identity\r\n', self.tls.sent)
        self.assertNotIn(b'Cookie:', self.tls.sent)
        self.assertTrue(self.raw.closed and self.tls.closed)
        self.assertEqual((self.budget.requests, self.budget.body_bytes), (1, 3))

    def test_invalid_url_before_dns(self):
        with self.assertRaises(PolicyViolation):
            h._fetch_gallery('https://www.fcbarcelona.com.example.com/', self.budget)
        self.dns.assert_not_called()

    def test_mixed_dns_rejected(self):
        self.dns.return_value = [answer(IP), answer('127.0.0.1')]
        with self.assertRaises(PolicyViolation): self.fetch()
        self.sock.assert_not_called()

    def test_empty_dns_rejected(self):
        self.dns.return_value = []
        with self.assertRaises(PolicyViolation): self.fetch()
        self.sock.assert_not_called()

    def test_peer_mismatch(self):
        self.raw.peer = ('8.8.8.8', 443)
        with self.assertRaisesRegex(h.TransportError, 'peer'): self.fetch()
        self.ctx.wrap_socket.assert_not_called()
        self.assertTrue(self.raw.closed)

    def test_tls_peer_mismatch(self):
        self.tls.peer = ('8.8.8.8', 443)
        with self.assertRaisesRegex(h.TransportError, 'peer'): self.fetch()
        self.assertEqual(self.tls.sent, b'')

    def test_tls_verification_required(self):
        self.ctx.check_hostname = False
        with self.assertRaisesRegex(h.TransportError, 'TLS verification'): self.fetch()
        self.ctx.wrap_socket.assert_not_called()

    def test_tls_certificate_error(self):
        self.ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError('synthetic failure')
        with self.assertRaisesRegex(h.TransportError, 'SSLCertVerificationError'): self.fetch()
        self.assertEqual(self.tls.sent, b'')
        self.assertTrue(self.raw.closed)

    def test_redirect_rejected(self):
        self.tls.data = wire(headers='Location: https://127.0.0.1/\r\nContent-Length: 0\r\n', status='302 Found')
        with self.assertRaisesRegex(h.TransportError, '302'): self.fetch()
        self.dns.assert_called_once()

    def test_status_rejected(self):
        self.tls.data = wire(status='404 Not Found')
        with self.assertRaisesRegex(h.TransportError, '404'): self.fetch()

    def test_media_type_rejected(self):
        self.tls.data = wire(headers='Content-Type: image/jpeg\r\nContent-Length: 3\r\n')
        with self.assertRaisesRegex(h.TransportError, 'text/html'): self.fetch()

    def test_encoding_rejected(self):
        self.tls.data = wire(headers='Content-Type: text/html\r\nContent-Length: 3\r\nContent-Encoding: gzip\r\n')
        with self.assertRaisesRegex(h.TransportError, 'encoding'): self.fetch()

    def test_framing_rejected(self):
        for extra in ('', 'Content-Length: 3\r\nContent-Length: 3\r\n', 'Content-Length: 3\r\nTransfer-Encoding: chunked\r\n', 'Content-Length: -3\r\n', 'Content-Length: 3, 3\r\n'):
            with self.subTest(extra=extra):
                self.tls.data = wire(headers='Content-Type: text/html\r\n'+extra)
                with self.assertRaises(h.TransportError): self.fetch()

    def test_oversized_body_rejected(self):
        self.tls.data = wire(headers=f'Content-Type: text/html\r\nContent-Length: {LIMITS.max_html_bytes+1}\r\n')
        with self.assertRaisesRegex(h.TransportError, 'oversized'): self.fetch()
        self.assertEqual(self.budget.body_bytes, 0)

    def test_truncation_charged(self):
        self.tls.data = wire(headers='Content-Type: text/html\r\nContent-Length: 6\r\n')
        with self.assertRaisesRegex(h.TransportError, 'Truncated'): self.fetch()
        self.assertEqual(self.budget.body_bytes, 3)

    def test_run_body_budget(self):
        self.budget.body_bytes = LIMITS.max_total_download_bytes - 2
        with self.assertRaisesRegex(h.TransportError, 'remaining run budget'): self.fetch()

    def test_request_budget(self):
        self.budget.requests = LIMITS.max_requests_per_run
        with self.assertRaisesRegex(h.TransportError, 'Request budget'): self.fetch()
        self.dns.assert_not_called()

    def test_expired_deadline(self):
        self.budget.deadline = time.monotonic() - 1
        with self.assertRaisesRegex(h.TransportError, 'deadline'): self.fetch()
        self.dns.assert_not_called()

if __name__ == '__main__':
    unittest.main()
