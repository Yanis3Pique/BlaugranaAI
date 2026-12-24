"""Phase 4B: worker-only decoder. Never call with untrusted input outside a sandbox.
No network or filesystem I/O. Integration and deployment are deliberately separate.
"""
from io import BytesIO
import struct
import warnings

from .canonical_bmp import encode_rgb24, MAX_OUTPUT_PIXELS, MAX_DIMENSION
from .policy import LIMITS

PINNED_PILLOW = '13.0.0'
MAX_INPUT_DIMENSION = 8192


class DecodeError(ValueError):
    """Image was rejected by the narrow decoder policy."""


def require_pinned_pillow():
    import PIL
    if PIL.__version__ != PINNED_PILLOW:
        raise DecodeError('Pillow version does not match the reviewed pin')


def detect_format(data: bytes) -> str:
    if type(data) is not bytes or not 12 <= len(data) <= LIMITS.max_image_bytes:
        raise DecodeError('Invalid input type or compressed size')
    if data.startswith(b'\xff\xd8\xff'):
        if not data.endswith(b'\xff\xd9'):
            raise DecodeError('Missing JPEG end marker')
        return 'JPEG'
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'PNG'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        if struct.unpack_from('<I', data, 4)[0] + 8 != len(data):
            raise DecodeError('Invalid WebP container length')
        return 'WEBP'
    raise DecodeError('Unsupported image signature')


def _check_image(im, expected):
    if im.format != expected:
        raise DecodeError('Decoder format mismatch')
    w, h = im.size
    if not (1 <= w <= MAX_INPUT_DIMENSION and 1 <= h <= MAX_INPUT_DIMENSION
            and w * h <= LIMITS.max_pixels):
        raise DecodeError('Input pixel or dimension limit exceeded')
    if getattr(im, 'is_animated', False) or getattr(im, 'n_frames', 1) != 1:
        raise DecodeError('Multiple frames prohibited')
    if im.mode not in ('RGB', 'L', 'RGBA', 'P', 'LA'):
        raise DecodeError('Unsupported source colour mode')
    return w, h


def _target(w, h):
    # Integer arithmetic avoids rounding above the canonical pixel budget.
    # Binary search for the largest scaled longest edge that fits both limits.
    edge = max(w, h)
    lo, hi = 1, min(edge, MAX_DIMENSION)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        tw, th = max(1, w * mid // edge), max(1, h * mid // edge)
        if tw * th <= MAX_OUTPUT_PIXELS:
            lo = mid
        else:
            hi = mid - 1
    return max(1, w * lo // edge), max(1, h * lo // edge)


def decode_to_bmp(data: bytes) -> bytes:
    """Decode immutable bytes into a fresh bounded BMP; worker-only API.

    This function does not establish a sandbox. Use only after the parent has
    verified OS restrictions. Global Pillow policies assume a dedicated,
    single-threaded worker. EXIF orientation and colour profiles are ignored.
    """
    expected = detect_format(data)
    require_pinned_pillow()
    from PIL import Image, ImageFile, UnidentifiedImageError

    old_pixels = Image.MAX_IMAGE_PIXELS
    old_truncated = ImageFile.LOAD_TRUNCATED_IMAGES
    try:
        Image.MAX_IMAGE_PIXELS = LIMITS.max_pixels
        ImageFile.LOAD_TRUNCATED_IMAGES = False
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            # Restrict plugin selection before opening, not just afterwards.
            with Image.open(BytesIO(data), formats=[expected]) as probe:
                _check_image(probe, expected)
                probe.verify()
            with Image.open(BytesIO(data), formats=[expected]) as im:
                w, h = _check_image(im, expected)
                im.load()
                if _check_image(im, expected) != (w, h):
                    raise DecodeError('Dimensions changed during decode')
                # Explicitly ignore EXIF orientation, profiles and metadata.
                # Transparency is discarded, not composited.
                with im.convert('RGB') as rgb:
                    size = _target(w, h)
                    if size != (w, h):
                        with rgb.resize(size, Image.Resampling.LANCZOS) as scaled:
                            return encode_rgb24(*size, scaled.tobytes())
                    return encode_rgb24(w, h, rgb.tobytes())
    except (OSError, SyntaxError, ValueError, OverflowError, MemoryError,
            Image.DecompressionBombError, Image.DecompressionBombWarning,
            UnidentifiedImageError) as exc:
        if isinstance(exc, DecodeError):
            raise
        raise DecodeError('Image decoding or reconstruction rejected') from exc
    finally:
        Image.MAX_IMAGE_PIXELS = old_pixels
        ImageFile.LOAD_TRUNCATED_IMAGES = old_truncated
