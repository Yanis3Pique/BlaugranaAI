"""Phase 4A: canonical 24-bit BMP encoder and strict output validator.

This is NOT a general image decoder or a sandbox. Only accept immutable,
packed, top-down RGB bytes from a bounded worker protocol. No I/O here.
The trusted controller must eventually receive a bounded snapshot of the
worker output, validate it, and publish its own copy after the worker exits.
"""
from dataclasses import dataclass
import struct

MAX_DIMENSION = 8192
MAX_OUTPUT_PIXELS = 3840 * 2160
HEADER_SIZE = 54
MAX_BMP_BYTES = HEADER_SIZE + 3 * MAX_OUTPUT_PIXELS + 3 * MAX_DIMENSION
_FILE = struct.Struct('<2sIHHI')
_INFO = struct.Struct('<IiiHHIIiiII')


class BitmapError(ValueError):
    """The proposed output is outside our deliberately narrow format."""


@dataclass(frozen=True, slots=True)
class BitmapInfo:
    width: int
    height: int
    stride: int
    file_size: int


def _layout(width: int, height: int) -> BitmapInfo:
    if type(width) is not int or type(height) is not int:
        raise BitmapError('Dimensions must be integers')
    if not (1 <= width <= MAX_DIMENSION and 1 <= height <= MAX_DIMENSION):
        raise BitmapError('Dimension limit exceeded')
    if width * height > MAX_OUTPUT_PIXELS:
        raise BitmapError('Pixel budget exceeded')
    stride = (width * 3 + 3) & ~3
    size = HEADER_SIZE + stride * height
    if size > MAX_BMP_BYTES:
        raise BitmapError('Output size limit exceeded')
    return BitmapInfo(width, height, stride, size)


def _header(info: BitmapInfo) -> bytes:
    return (_FILE.pack(b'BM', info.file_size, 0, 0, HEADER_SIZE)
            + _INFO.pack(40, info.width, info.height, 1, 24, 0,
                         info.stride * info.height, 0, 0, 0, 0))


def encode_rgb24(width: int, height: int, rgb: bytes) -> bytes:
    """Build a fresh BMP from exactly width*height*3 top-down RGB bytes.

    No remote headers, filenames, metadata, or compressed data are copied.
    BMP rows are bottom-up BGR with zero padding to a 4-byte boundary.
    """
    info = _layout(width, height)
    if type(rgb) is not bytes or len(rgb) != width * height * 3:
        raise BitmapError('Expected exact immutable packed RGB byte count')
    result = bytearray(info.file_size)
    result[:HEADER_SIZE] = _header(info)
    row_bytes = width * 3
    for y in range(height):
        row = rgb[y * row_bytes:(y + 1) * row_bytes]
        dest = HEADER_SIZE + (height - 1 - y) * info.stride
        result[dest:dest + row_bytes:3] = row[2::3]
        result[dest + 1:dest + row_bytes:3] = row[1::3]
        result[dest + 2:dest + row_bytes:3] = row[0::3]
    output = bytes(result)
    validate_bmp(output)
    return output


def validate_bmp(data: bytes) -> BitmapInfo:
    """Check only our canonical format; reject even noncanonical valid BMPs.

    Pixel bytes are arbitrary colors, not evidence that an image is safe or
    authentic. This does not detect steganography or every Windows decoder bug.
    """
    if type(data) is not bytes or not HEADER_SIZE <= len(data) <= MAX_BMP_BYTES:
        raise BitmapError('Invalid BMP input type or length')
    # Fixed offsets, no attacker-directed offsets or dynamic structure parsing.
    width, height = struct.unpack_from('<ii', data, 18)
    info = _layout(width, height)
    if len(data) != info.file_size or data[:HEADER_SIZE] != _header(info):
        raise BitmapError('Noncanonical BMP header or length')
    padding = info.stride - width * 3
    if padding:
        zeros = b'\0' * padding
        for row in range(height):
            end = HEADER_SIZE + (row + 1) * info.stride
            if data[end-padding:end] != zeros:
                raise BitmapError('Nonzero row padding')
    return info
