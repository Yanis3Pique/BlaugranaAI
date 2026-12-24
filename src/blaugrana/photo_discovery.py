"""Offline candidate extraction, not proof of gallery membership or file safety.
Run on untrusted HTML only in a bounded sandbox. No network or filesystem I/O.
"""
from dataclasses import dataclass
from datetime import date
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit
from .security.policy import GALLERY_HOST, LIMITS
from .security.url_policy import PolicyViolation

MAX_TAGS = 50_000
MAX_PHOTOS = 200
MAX_VARIANTS = 1000
MAX_ATTR = 16_384
MAX_DIMENSION = 8192
_IGNORED = frozenset({'script', 'style', 'template', 'noscript', 'textarea',
                      'title', 'xmp', 'iframe', 'noembed', 'noframes', 'plaintext', 'svg', 'math'})
_PATH = re.compile(r'/photo-resources/(?:fcbarcelona/photo/)?([0-9]{4})/([0-9]{2})/([0-9]{2})/'
                   r'([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/'
                   r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,199}\.(?:jpe?g|png|webp)', re.ASCII | re.IGNORECASE)
_QUERY = re.compile(r'(width|height)=([1-9][0-9]{0,3})', re.ASCII)
_DESCRIPTOR = re.compile(r'(?:[1-9][0-9]{0,3}w|[1-9](?:\.[0-9]{1,2})?x)', re.ASCII)

class PhotoDiscoveryError(ValueError):
    pass

@dataclass(frozen=True, slots=True)
class PhotoCandidate:
    asset_id: str
    url: str
    width: int | None
    height: int | None


def validate_photo_url(url: str) -> PhotoCandidate:
    """Strict lexical policy for observed first-party image path shapes only."""
    if type(url) is not str or not 1 <= len(url) <= LIMITS.max_url_chars:
        raise PolicyViolation('Invalid URL type or length')
    if not url.isascii() or any(not 33 <= ord(c) <= 126 for c in url):
        raise PolicyViolation('Invalid URL characters')
    if any(c in url for c in ('\\', '%', '@', '#')):
        raise PolicyViolation('Ambiguous URL syntax')
    if not url.startswith('https://'):
        raise PolicyViolation('HTTPS required')
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise PolicyViolation('Malformed URL') from exc
    if parts.scheme != 'https' or parts.netloc != GALLERY_HOST:
        raise PolicyViolation('Host not approved')
    match = _PATH.fullmatch(parts.path)
    if not match or '..' in parts.path:
        raise PolicyViolation('Image path not approved')
    try:
        date(*(int(v) for v in match.group(1, 2, 3)))
    except ValueError as exc:
        raise PolicyViolation('Invalid image date') from exc
    dimensions = {}
    if '?' in url:
        for item in parts.query.split('&'):
            param = _QUERY.fullmatch(item)
            if not param:
                raise PolicyViolation('Image query not approved')
            key, raw = param.groups()
            value = int(raw)
            if key in dimensions or value > MAX_DIMENSION:
                raise PolicyViolation('Duplicate or excessive dimensions')
            dimensions[key] = value
    width, height = dimensions.get('width'), dimensions.get('height')
    if width and height and width * height > LIMITS.max_pixels:
        raise PolicyViolation('Requested pixel count exceeds policy')
    return PhotoCandidate(match.group(4).lower(), url, width, height)


class _PhotoParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = 0
        self.ignored = []
        self.by_id = {}
        self.seen = set()

    def _count(self):
        self.tags += 1
        if self.tags > MAX_TAGS:
            raise PhotoDiscoveryError('HTML tag budget exceeded')

    def _add(self, url):
        if url.startswith('/photo-resources/'):
            url = 'https://' + GALLERY_HOST + url
        try:
            candidate = validate_photo_url(url)
        except PolicyViolation:
            return
        if url in self.seen:
            return
        if len(self.seen) >= MAX_VARIANTS:
            raise PhotoDiscoveryError('Photo variant budget exceeded')
        self.seen.add(url)
        base = url.split('?', 1)[0]
        if candidate.asset_id not in self.by_id:
            if len(self.by_id) >= MAX_PHOTOS:
                raise PhotoDiscoveryError('Photo asset budget exceeded')
            self.by_id[candidate.asset_id] = (base, [])
        old_base, variants = self.by_id[candidate.asset_id]
        if old_base != base:
            raise PhotoDiscoveryError('Conflicting paths for the same asset ID')
        variants.append(candidate)

    def handle_starttag(self, tag, attrs):
        self._count()
        if tag in _IGNORED:
            self.ignored.append(tag)
            return
        if self.ignored or tag not in ('img', 'source'):
            return
        names = [name for name, _ in attrs]
        if len(set(names)) != len(names):
            return
        for key, value in attrs:
            if key not in ('src', 'data-src', 'srcset', 'data-srcset', 'data-image-src') or not value:
                continue
            if len(value) > MAX_ATTR:
                raise PhotoDiscoveryError('Image attribute budget exceeded')
            if key in ('src', 'data-src'):
                self._add(value)
                continue
            # Deliberately restricted srcset grammar. Do not recover from
            # malformed or mixed data URL lists, or reinterpret descriptors.
            entries = value.split(',')
            if len(entries) > 32:
                raise PhotoDiscoveryError('Image list budget exceeded')
            parsed = []
            for entry in entries:
                if not entry.isascii() or any(ord(c) < 32 and c not in '\t\n\r' for c in entry):
                    break
                fields = entry.split()
                if not 1 <= len(fields) <= 2 or (len(fields) == 2 and not _DESCRIPTOR.fullmatch(fields[1])):
                    break
                if not fields[0].startswith(('https://', '/photo-resources/')):
                    break
                parsed.append(fields[0])
            else:
                for url in parsed:
                    self._add(url)

    def handle_endtag(self, tag):
        self._count()
        if self.ignored and tag == self.ignored[-1] and tag != 'plaintext':
            self.ignored.pop()

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)


def discover_photos(html: bytes) -> tuple[PhotoCandidate, ...]:
    """One observed URL per asset, preferring explicit largest pixel area.
    Dimension hints are untrusted; no URLs are fabricated or rewritten except
    adding the fixed origin to an explicitly root-relative path.
    """
    if type(html) is not bytes or not 0 < len(html) <= LIMITS.max_html_bytes:
        raise PhotoDiscoveryError('Invalid or oversized HTML input')
    try:
        text = html.decode('utf-8-sig', errors='strict')
    except UnicodeError as exc:
        raise PhotoDiscoveryError('Only valid UTF-8 HTML supported') from exc
    if '\0' in text:
        raise PhotoDiscoveryError('NUL in HTML input')
    parser = _PhotoParser()
    try:
        parser.feed(text)
        parser.close()
    except (ValueError, AssertionError) as exc:
        if isinstance(exc, PhotoDiscoveryError):
            raise
        raise PhotoDiscoveryError('HTML parser rejected input') from exc
    if not parser.by_id:
        raise PhotoDiscoveryError('No approved image candidates; unsupported page')
    def score(p):
        return ((p.width or 0) * (p.height or 0), max(p.width or 0, p.height or 0))
    return tuple(max(variants, key=score) for _, variants in parser.by_id.values())
