import unittest
import hashlib
import tempfile
from pathlib import Path
from src.blaugrana.near_duplicate_audit import perceptual_hash, find_pairs, Record, scan
from src.blaugrana.dataset import Batch, InputPhoto
from src.blaugrana.security.canonical_bmp import encode_rgb24, BitmapError


def picture(w,h,reverse=False):
    # Same normalized monotonic ramp at different sizes.
    raw = bytearray()
    for y in range(h):
        for x in range(w):
            v = (x*100//w + y*100//h)
            if reverse:
                v = 255-v
            raw.extend((v,v,v))
    return encode_rgb24(w,h,bytes(raw))


def record(name, fingerprint, label='positive', group='g1'):
    return Record(name,'test.webp',label,group,'0'*64,fingerprint)


class NearDuplicateTests(unittest.TestCase):
    def test_resize(self):
        self.assertEqual(perceptual_hash(picture(90,90)), perceptual_hash(picture(180,120)))

    def test_reverse(self):
        a = perceptual_hash(picture(90,90))
        b = perceptual_hash(picture(90,90,True))
        self.assertEqual((a^b).bit_count(),144)

    def test_invalid_bmp(self):
        with self.assertRaises(BitmapError):
            perceptual_hash(b'MZ')

    def test_small(self):
        self.assertEqual(perceptual_hash(encode_rgb24(1,1,b'\x11\x22\x33')),0)

    def test_pair_threshold(self):
        a,b,c = record('a',0),record('b',7),record('c',2**144-1)
        self.assertEqual(list(find_pairs([a,b,c],3)),[(a,b,3)])
        self.assertEqual(list(find_pairs([a,b,c],2)),[])

    def test_cross_group_label(self):
        a,b = record('a',0),record('b',1,'negative','g2')
        self.assertEqual(list(find_pairs([a,b])),[(a,b,1)])

    def test_threshold_validation(self):
        for t in [-1,25,True,1.5]:
            with self.assertRaises(ValueError):
                list(find_pairs([],t))

    def test_no_self_pairs(self):
        self.assertEqual(list(find_pairs([record('a',0)])),[])

    def test_scan_verified_batches(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            for i, size in enumerate((90,180)):
                data = bytes([i+1])
                batch = Batch('positive', f'g{i}', f'b{i}')
                batch.add(InputPhoto(f'photo{i}.webp', hashlib.sha256(data).hexdigest(), data), picture(size,size))
                batch.publish(parent)
            before = {p.relative_to(parent): p.read_bytes() for p in parent.rglob('*') if p.is_file()}
            records = scan(parent)
            self.assertEqual(len(records), 2)
            self.assertEqual(len(list(find_pairs(records))), 1)
            after = {p.relative_to(parent): p.read_bytes() for p in parent.rglob('*') if p.is_file()}
            self.assertEqual(before, after)

    def test_scan_rejects_tampered_bmp(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            batch = Batch('positive','g1','b1')
            data = b'x'
            batch.add(InputPhoto('photo.webp',hashlib.sha256(data).hexdigest(),data),picture(90,90))
            dest = batch.publish(parent)
            file = next(dest.glob('*.bmp'))
            blob = bytearray(file.read_bytes())
            blob[54] ^= 1
            file.write_bytes(blob)
            with self.assertRaises(ValueError):
                scan(parent)
