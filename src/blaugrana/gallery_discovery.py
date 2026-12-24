"""Phase 3A: offline gallery-link extraction. Not a browser or a downloader.
Run against untrusted HTML only inside a bounded worker in production.
All returned links remain untrusted candidates requiring transport validation.
"""
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .security.policy import GALLERY_HOST, GALLERY_ROOT, LIMITS
from .security.url_policy import PolicyViolation, validate_gallery_url

MAX_GALLERIES = 100
MAX_TAGS = 50_000
# Conservative handling of inert/raw-text containers. HTMLParser is not an
# HTML5 browser parser; this is deliberately not a general HTML sanitizer.
_IGNORED = frozenset({'script', 'style', 'template', 'noscript', 'textarea',
                      'title', 'xmp', 'iframe', 'noembed', 'noframes', 'plaintext'})


class DiscoveryError(ValueError):
    """Invalid, excessive or unsupported gallery index input."""


@dataclass(frozen=True, slots=True)
class Gallery:
    gallery_id: str
    slug: str
    url: str


def _candidate(href):
    if not isinstance(href, str) or not 1 <= len(href) <= LIMITS.max_url_chars:
        return None
    # No urljoin: do not normalize ambiguous paths or honor an HTML base URL.
    if href.startswith(GALLERY_ROOT + '/'):
        href = 'https://' + GALLERY_HOST + href
    try:
        validate_gallery_url(href)
    except PolicyViolation:
        return None
    parts = urlsplit(href).path.rstrip('/').split('/')
    if len(parts) != len(GALLERY_ROOT.split('/')) + 2:
        return None  # index itself, rather than a gallery
    gallery_id, slug = parts[-2:]
    # Reject aliases like 000123 rather than silently merging them.
    if gallery_id.startswith('0'):
        return None
    url = f'https://{GALLERY_HOST}{GALLERY_ROOT}/{gallery_id}/{slug}'
    validate_gallery_url(url)
    return Gallery(gallery_id, slug, url)


class _IndexParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.galleries = {}
        self.tags = 0
        self.ignored = []

    def _count(self):
        self.tags += 1
        if self.tags > MAX_TAGS:
            raise DiscoveryError('HTML tag budget exceeded')

    def handle_starttag(self, tag, attrs):
        self._count()
        if tag in _IGNORED:
            self.ignored.append(tag)
            return
        if self.ignored or tag != 'a':
            return
        hrefs = [value for key, value in attrs if key == 'href']
        if len(hrefs) != 1:
            return
        gallery = _candidate(hrefs[0])
        if gallery is None:
            return
        previous = self.galleries.get(gallery.gallery_id)
        if previous is not None:
            if previous != gallery:
                raise DiscoveryError('Conflicting URLs for the same gallery ID')
            return
        if len(self.galleries) >= MAX_GALLERIES:
            raise DiscoveryError('Gallery count exceeded')
        self.galleries[gallery.gallery_id] = gallery

    def handle_endtag(self, tag):
        self._count()
        if self.ignored and tag == self.ignored[-1] and tag != 'plaintext':
            self.ignored.pop()

    def handle_startendtag(self, tag, attrs):
        # Do not let an HTML self-closing slash end a raw-text container.
        self.handle_starttag(tag, attrs)


def discover_galleries(html: bytes) -> tuple[Gallery, ...]:
    """Return distinct candidate galleries in document order; no I/O.

    UTF-8 only; missing galleries are treated as an unsupported index, not
    evidence that there are no new galleries. Ordering is not a date claim.
    """
    if type(html) is not bytes or not 0 < len(html) <= LIMITS.max_html_bytes:
        raise DiscoveryError('Invalid or oversized HTML input')
    try:
        text = html.decode('utf-8-sig', errors='strict')
    except UnicodeError as exc:
        raise DiscoveryError('Only valid UTF-8 HTML supported') from exc
    if '\x00' in text:
        raise DiscoveryError('NUL in HTML input')
    parser = _IndexParser()
    try:
        parser.feed(text)
        parser.close()
    except (ValueError, AssertionError) as exc:
        if isinstance(exc, DiscoveryError):
            raise
        raise DiscoveryError('HTML parser rejected input') from exc
    if not parser.galleries:
        raise DiscoveryError('No approved gallery links found; unsupported index')
    return tuple(parser.galleries.values())
