"""Experimental personal dataset collection. Run only inside verified AppContainer.
The parent supplies fixed output files and enforces a hard process deadline.
"""
from contextlib import ExitStack
import hashlib
import http.client
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit
from . import policy
from . import http_transport as h
from .url_policy import validate_gallery_url
from ..gallery_discovery import discover_galleries
from ..photo_discovery import validate_photo_url
from ..gallery_discovery import _candidate
from ..gallery_slides import discover_gallery_slides, inventory_document, inventory_page

MAX_PHOTOS = 8
MAX_BODY = 16 * 1024**2  # includes the gallery HTML and images
MAX_IMAGE = 8 * 1024**2
MEDIA = {'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp'}


def signature_matches(blob, media):
    if media == 'image/jpeg': return blob.startswith(b'\xff\xd8\xff')
    if media == 'image/png': return blob.startswith(b'\x89PNG\r\n\x1a\n')
    if media == 'image/webp': return len(blob) >= 12 and blob[:4] == b'RIFF' and blob[8:12] == b'WEBP'
    return False


def read_response(response, conn, budget, deadline, image=False):
    if response.status != 200 or response.headers.defects:
        raise h.TransportError(f'Rejected HTTP status or headers: {response.status}')
    media = (h._single_header(response, 'Content-Type') or '').split(';', 1)[0].strip().lower()
    if media not in (MEDIA if image else {'text/html'}):
        raise h.TransportError('Unexpected content type')
    encoding = h._single_header(response, 'Content-Encoding')
    if encoding is not None and encoding.lower() != 'identity':
        raise h.TransportError('Compressed response rejected')
    length = h._single_header(response, 'Content-Length')
    transfer = h._single_header(response, 'Transfer-Encoding')
    # Use the standard library chunk parser with bounded body reads and a hard
    # worker deadline. No ambiguous framing, unknown coding or close framing.
    if transfer is not None and (transfer.lower() != 'chunked' or length is not None or not response.chunked):
        raise h.TransportError('Ambiguous transfer encoding')
    cap = min(MAX_IMAGE if image else policy.LIMITS.max_html_bytes, MAX_BODY - budget.body_bytes)
    if cap <= 0:
        raise h.TransportError('Gallery byte budget exhausted')
    if transfer is None:
        if length is None or not re.fullmatch(r'[0-9]{1,10}', length) or not 0 < int(length) <= cap:
            raise h.TransportError('Invalid or oversized Content-Length')
        expected = int(length)
    else:
        expected = None
    body = bytearray()
    while expected is None or len(body) < expected:
        conn.settimeout(h._timeout(budget, deadline))
        n = min(65536, cap - len(body) + 1, expected - len(body) if expected is not None else 65536)
        chunk = response.read1(n)
        if not chunk: break
        budget.charge(len(chunk))
        body.extend(chunk)
        if len(body) > cap: raise h.TransportError('Response body exceeded limit')
    if not body or (expected is not None and len(body) != expected):
        raise h.TransportError('Empty or truncated response')
    h._timeout(budget, deadline)
    data = bytes(body)
    if image and not signature_matches(data, media):
        raise h.TransportError('Image signature does not match media type')
    return data, media


class CollectionTimeout(RuntimeError):
    """Only a socket timeout during the bounded fetch is retryable."""


def fetch(url, budget, image=False):
    try:
        return _fetch(url, budget, image)
    except TimeoutError as exc:
        raise CollectionTimeout('Network operation timed out') from exc


def _fetch(url, budget, image=False):
    if image: validate_photo_url(url)
    else: validate_gallery_url(url)
    budget.begin()
    deadline = time.monotonic() + 20
    ip = h._resolve_ipv4()
    with ExitStack() as stack:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        stack.callback(raw.close)
        raw.settimeout(h._timeout(budget, deadline)); raw.connect((ip,443))
        if raw.getpeername() != (ip,443): raise h.TransportError('Peer mismatch')
        raw.settimeout(h._timeout(budget, deadline))
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(['http/1.1'])
        if not ctx.check_hostname or ctx.verify_mode != ssl.CERT_REQUIRED: raise h.TransportError('TLS required')
        conn = ctx.wrap_socket(raw, server_hostname=policy.GALLERY_HOST, suppress_ragged_eofs=False)
        stack.callback(conn.close)
        if conn.getpeername() != (ip,443) or conn.selected_alpn_protocol() not in (None,'http/1.1'):
            raise h.TransportError('TLS peer or protocol mismatch')
        parts = urlsplit(url)
        path = parts.path + ('?' + parts.query if parts.query else '')
        accept = 'image/jpeg, image/png, image/webp' if image else 'text/html'
        request = (f'GET {path} HTTP/1.1\r\nHost: {policy.GALLERY_HOST}\r\nUser-Agent: BlaugranaAI-personal-collector/0.1\r\nAccept: {accept}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n').encode('ascii')
        conn.settimeout(h._timeout(budget, deadline)); conn.sendall(request)
        conn.settimeout(h._timeout(budget, deadline))
        response = http.client.HTTPResponse(conn, method='GET')
        stack.callback(response.close); response.begin()
        return read_response(response, conn, budget, deadline, image)


def sample(items):
    # Include the first two (where lineups often occur), then spread the rest.
    n = len(items)
    if n <= MAX_PHOTOS: return list(items)
    indices = [0,1] + [2 + i*(n-3)//5 for i in range(6)]
    return [items[i] for i in indices]


def sample_wallpapers(items):
    # URL dimensions are hints, not verified decoded sizes. Prefer desktop
    # candidates while retaining the existing bounded sampling fallback.
    preferred = [p for p in items if p.width is not None and p.height is not None
                 and p.width >= 1280 and p.height >= 700 and p.width >= 1.3 * p.height]
    unknown = [p for p in items if p.width is None or p.height is None]
    other = [p for p in items if p not in preferred and p not in unknown]
    chosen = sample(preferred)
    for pool in (unknown, other):
        slots = MAX_PHOTOS - len(chosen)
        if slots <= 0:
            break
        chosen.extend(sample(pool)[:slots])
    return chosen


def run(root, task, endpoint=None, offset=None, inventory_digest=None):
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED: raise RuntimeError('Production gates must stay off')
    out = root / 'writable'
    budget = h.RunBudget(deadline=time.monotonic()+110)
    if task == 'index':
        html, _ = fetch(policy.GALLERY_URL, budget)
        result = [g.url for g in discover_galleries(html)]
    elif task == 'inspect':
        validate_gallery_url(endpoint)
        # One bounded HTML request only; never execute page code or fetch
        # linked images for this diagnostic. Reuse an existing output slot.
        html, _ = fetch(endpoint, budget)
        if not 0 < len(html) <= policy.LIMITS.max_html_bytes:
            raise RuntimeError('Invalid diagnostic HTML size')
        (out / 'photo-00.bin').write_bytes(html)
        result = [{'kind':'gallery-html', 'size':len(html),
                   'sha256':hashlib.sha256(html).hexdigest()}]
    elif task in ('gallery','gallery-inventory','gallery-page'):
        gallery = _candidate(endpoint)
        if gallery is None or endpoint != gallery.url:
            raise ValueError('Canonical gallery URL required')
        html, _ = fetch(endpoint, budget)
        inventory = discover_gallery_slides(html, gallery.gallery_id)
        if task == 'gallery-inventory':
            result = inventory_document(inventory)
        else:
            if task == 'gallery-page':
                if (type(offset) is not str or not re.fullmatch(r'0|[1-9][0-9]{0,2}', offset)
                    or inventory.digest != inventory_digest):
                    raise ValueError('Gallery inventory changed or invalid page argument')
                selected = inventory_page(inventory,int(offset))
            else:
                selected = sample(inventory.photos)
            result = []
            for p in selected:
                time.sleep(0.65)
                if budget.body_bytes >= MAX_BODY:
                    raise h.TransportError('Gallery byte budget exhausted')
                blob, media = fetch(p.url, budget, image=True)
                slot = len(result)
                (out / f'photo-{slot:02d}.bin').write_bytes(blob)
                result.append({'url':p.url,'media':media,'size':len(blob)})
    else: raise ValueError('Unknown task')
    (out / 'result.txt').write_text(json.dumps(result,ensure_ascii=True),encoding='ascii')
    return 71
