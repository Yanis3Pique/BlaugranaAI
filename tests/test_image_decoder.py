"""Synthetic fixtures only. Do not substitute downloaded files in these tests."""
import io
import struct
import unittest
from unittest.mock import patch

import PIL
from PIL import Image, ImageFile
from src.blaugrana.security import image_decoder as d
from src.blaugrana.security.canonical_bmp import validate_bmp, MAX_OUTPUT_PIXELS


def sample(fmt='PNG', mode='RGB', size=(17, 9), **kwargs):
    with Image.new(mode, size) as im, io.BytesIO() as buf:
        im.save(buf, format=fmt, **kwargs)
        return buf.getvalue()


class DecoderTests(unittest.TestCase):
    def test_version(self):
        d.require_pinned_pillow()
    def test_version_rejection(self):
        with patch.object(PIL, '__version__', '0.0.0'):
            with self.assertRaises(d.DecodeError):
                d.require_pinned_pillow()
    def test_png(self):
        self.assertEqual(validate_bmp(d.decode_to_bmp(sample())).width, 17)
    def test_jpeg(self):
        self.assertEqual(validate_bmp(d.decode_to_bmp(sample('JPEG'))).height, 9)
    def test_webp(self):
        self.assertEqual(validate_bmp(d.decode_to_bmp(sample('WEBP'))).width, 17)
    def test_grayscale(self):
        validate_bmp(d.decode_to_bmp(sample(mode='L')))
    def test_alpha(self):
        validate_bmp(d.decode_to_bmp(sample(mode='RGBA')))
    def test_palette(self):
        validate_bmp(d.decode_to_bmp(sample(mode='P')))
    def test_unsupported(self):
        for fmt in ('GIF', 'BMP', 'TIFF'):
            with self.subTest(fmt=fmt), self.assertRaises(d.DecodeError):
                d.decode_to_bmp(sample(fmt))
    def test_fake_executable(self):
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(b'MZ'+b'\0'*100)
    def test_bad_input(self):
        for x in (None, '', bytearray(sample()), b'', b'X'*(d.LIMITS.max_image_bytes+1)):
            with self.subTest(t=type(x)), self.assertRaises(d.DecodeError):
                d.detect_format(x)
    def test_corrupt_png(self):
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(b'\x89PNG\r\n\x1a\n'+b'\0'*40)
    def test_truncated_jpeg(self):
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(sample('JPEG')[:-8])
    def test_truncated_png(self):
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(sample()[:50])
    def test_webp_container_length(self):
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(sample('WEBP')+b'extra')
    def test_cmyk_rejected(self):
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(sample('JPEG', mode='CMYK'))
    def test_animated_png(self):
        with Image.new('RGB',(16,16),'red') as a, Image.new('RGB',(16,16),'blue') as b, io.BytesIO() as buf:
            a.save(buf, format='PNG', save_all=True, append_images=[b], duration=100, loop=0)
            with self.assertRaises(d.DecodeError):
                d.decode_to_bmp(buf.getvalue())
    def test_animated_webp(self):
        with Image.new('RGB',(16,16),'red') as a, Image.new('RGB',(16,16),'blue') as b, io.BytesIO() as buf:
            a.save(buf, format='WEBP', save_all=True, append_images=[b], duration=100, loop=0)
            with self.assertRaises(d.DecodeError):
                d.decode_to_bmp(buf.getvalue())
    def test_dimension_budget(self):
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(sample(size=(8193,1)))
    def test_pixel_budget_warning(self):
        from dataclasses import replace
        with patch.object(d, 'LIMITS', replace(d.LIMITS, max_pixels=100)):
            with self.assertRaises(d.DecodeError):
                d.decode_to_bmp(sample(size=(11,10)))
    def test_resize_budget(self):
        with patch.object(d, 'MAX_OUTPUT_PIXELS', 100):
            info=validate_bmp(d.decode_to_bmp(sample(size=(40,20))))
            self.assertLessEqual(info.width*info.height,100)
            self.assertEqual((info.width,info.height),(14,7))
    def test_target_bounds(self):
        for w,h in [(8192,4000),(4000,8192),(3840,2160),(1,8192),(8192,1)]:
            x,y=d._target(w,h)
            self.assertLessEqual(x*y,MAX_OUTPUT_PIXELS)
            self.assertTrue(1<=x<=w and 1<=y<=h)
    def test_metadata_not_copied(self):
        from PIL.PngImagePlugin import PngInfo
        info=PngInfo(); info.add_text('test','UNIQUE_METADATA_ONLY_123456')
        result=d.decode_to_bmp(sample(pnginfo=info))
        self.assertNotIn(b'UNIQUE_METADATA_ONLY_123456',result)
        validate_bmp(result)
    def test_pillow_state_restored(self):
        old=(Image.MAX_IMAGE_PIXELS,ImageFile.LOAD_TRUNCATED_IMAGES)
        with self.assertRaises(d.DecodeError):
            d.decode_to_bmp(b'\x89PNG\r\n\x1a\n'+b'\0'*40)
        self.assertEqual(old,(Image.MAX_IMAGE_PIXELS,ImageFile.LOAD_TRUNCATED_IMAGES))
    def test_formats_passed_to_open(self):
        with patch.object(Image,'open',wraps=Image.open) as op:
            d.decode_to_bmp(sample())
            self.assertEqual(op.call_count,2)
            for call in op.call_args_list:
                self.assertEqual(call.kwargs['formats'],['PNG'])
