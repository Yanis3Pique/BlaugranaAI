import random
import struct
import unittest
from unittest.mock import patch

from src.blaugrana.security import canonical_bmp as bmp


class CanonicalBitmapTests(unittest.TestCase):
    def setUp(self):
        # Top row red, green; bottom row blue, white.
        self.rgb = bytes.fromhex('ff0000 00ff00 0000ff ffffff')
        self.data = bmp.encode_rgb24(2, 2, self.rgb)

    def mutate(self, offset, fmt, value):
        data = bytearray(self.data)
        struct.pack_into(fmt, data, offset, value)
        return bytes(data)

    def test_exact_pixel_order(self):
        self.assertEqual(self.data[54:], bytes.fromhex(
            'ff0000 ffffff 0000 0000ff 00ff00 0000'))

    def test_exact_headers(self):
        self.assertEqual(struct.unpack_from('<2sIHHI', self.data),
                         (b'BM', 70, 0, 0, 54))
        self.assertEqual(struct.unpack_from('<IiiHHIIiiII', self.data, 14),
                         (40, 2, 2, 1, 24, 0, 16, 0, 0, 0, 0))

    def test_valid_info(self):
        self.assertEqual(bmp.validate_bmp(self.data), bmp.BitmapInfo(2,2,8,70))

    def test_padding_all_widths(self):
        for width in range(1,9):
            with self.subTest(width=width):
                pixels = b'\x11\x22\x33' * width * 3
                data = bmp.encode_rgb24(width,3,pixels)
                info = bmp.validate_bmp(data)
                row = b'\x33\x22\x11' * width + b'\0' * (info.stride-width*3)
                self.assertEqual(data[54:], row*3)

    def test_invalid_dimension_types(self):
        for dim in (True, 1.0, '1', None):
            with self.subTest(dim=dim), self.assertRaises(bmp.BitmapError):
                bmp.encode_rgb24(dim, 1, b'abc')

    def test_dimension_limits(self):
        for dim in (0,-1,bmp.MAX_DIMENSION+1,2**100):
            with self.subTest(dim=dim), self.assertRaises(bmp.BitmapError):
                bmp.encode_rgb24(1,dim,b'')

    def test_pixel_budget(self):
        with self.assertRaisesRegex(bmp.BitmapError, 'Pixel budget'):
            bmp.encode_rgb24(4096,4096,b'')

    def test_rgb_length_and_type(self):
        for data in (b'',b'ab',b'abcd',bytearray(b'abc'),memoryview(b'abc'),'abc'):
            with self.subTest(data=data), self.assertRaises(bmp.BitmapError):
                bmp.encode_rgb24(1,1,data)

    def test_bad_signature(self):
        with self.assertRaises(bmp.BitmapError):
            bmp.validate_bmp(b'MZ'+self.data[2:])

    def test_short_and_trailing(self):
        for data in (b'',self.data[:53],self.data[:-1],self.data+b'payload'):
            with self.subTest(data=data), self.assertRaises(bmp.BitmapError):
                bmp.validate_bmp(data)

    def test_forged_lengths(self):
        for offset in (2,34):
            for size in (0,1,2**32-1):
                with self.subTest(offset=offset,size=size), self.assertRaises(bmp.BitmapError):
                    bmp.validate_bmp(self.mutate(offset,'<I',size))

    def test_reserved_and_offset(self):
        for offset,fmt,value in ((6,'<H',1),(8,'<H',1),(10,'<I',0),(10,'<I',55)):
            with self.subTest(offset=offset,value=value), self.assertRaises(bmp.BitmapError):
                bmp.validate_bmp(self.mutate(offset,fmt,value))

    def test_header_variants_rejected(self):
        for offset,fmt,value in ((14,'<I',108),(14,'<I',124),(26,'<H',2),
                                 (28,'<H',32),(28,'<H',8),(30,'<I',1),
                                 (30,'<I',3),(30,'<I',4),(30,'<I',5)):
            with self.subTest(offset=offset,value=value), self.assertRaises(bmp.BitmapError):
                bmp.validate_bmp(self.mutate(offset,fmt,value))

    def test_noncanonical_metadata(self):
        for offset in (38,42,46,50):
            with self.subTest(offset=offset), self.assertRaises(bmp.BitmapError):
                bmp.validate_bmp(self.mutate(offset,'<I',1))

    def test_forged_dimensions(self):
        for offset in (18,22):
            for dim in (0,-2,-2**31,8193,2**31-1):
                with self.subTest(offset=offset,dim=dim), self.assertRaises(bmp.BitmapError):
                    bmp.validate_bmp(self.mutate(offset,'<i',dim))

    def test_nonzero_padding_rejected(self):
        for offset in (60,61,68,69):
            with self.subTest(offset=offset), self.assertRaises(bmp.BitmapError):
                bmp.validate_bmp(self.mutate(offset,'<B',255))

    def test_mutable_input_rejected(self):
        with self.assertRaises(bmp.BitmapError):
            bmp.validate_bmp(bytearray(self.data))

    def test_every_header_byte_mutation_rejected(self):
        for offset in range(54):
            mutated = bytearray(self.data)
            mutated[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(bmp.BitmapError):
                bmp.validate_bmp(bytes(mutated))

    def test_random_small_rgb_roundtrip(self):
        rng = random.Random(42)
        for _ in range(40):
            width,height = rng.randint(1,20),rng.randint(1,20)
            pixels = rng.randbytes(width*height*3)
            data = bmp.encode_rgb24(width,height,pixels)
            info = bmp.validate_bmp(data)
            recovered = bytearray()
            for y in range(height):
                pos = 54 + (height-1-y)*info.stride
                for x in range(width):
                    recovered.extend(data[pos+3*x:pos+3*x+3][::-1])
            self.assertEqual(bytes(recovered),pixels)

    def test_no_io(self):
        with patch('builtins.open', side_effect=AssertionError('file I/O')), \
             patch('socket.socket', side_effect=AssertionError('network I/O')):
            self.assertEqual(bmp.validate_bmp(bmp.encode_rgb24(1,1,b'abc')).width,1)

    def test_full_4k(self):
        w,h=3840,2160
        data=bmp.encode_rgb24(w,h,b'\x11\x22\x33'*(w*h))
        self.assertEqual(bmp.validate_bmp(data),bmp.BitmapInfo(w,h,11520,24883254))

if __name__ == '__main__':
    unittest.main()
