import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from src.blaugrana.dataset import Batch, InputPhoto, collect, identifier, MAX_FILES
from src.blaugrana.security.canonical_bmp import encode_rgb24


def photo(data=b'example', name='a.webp'):
    return InputPhoto(name, hashlib.sha256(data).hexdigest(), data)


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.bmp = encode_rgb24(2, 1, bytes([10,20,30,40,50,60]))
        self.batch = Batch('positive', 'reference-unknown', 'batch-one')

    def test_identifiers(self):
        self.assertEqual(identifier('gallery-123'), 'gallery-123')
        for value in ('../escape', 'a/b', 'CON', 'nul', 'com1', 'a.b', 'a'*49, '', 'a\\b'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                identifier(value)

    def test_invalid_label(self):
        with self.assertRaises(ValueError): Batch('unknown', 'group', 'batch')

    def test_collect_dedup(self):
        (self.root/'a.webp').write_bytes(b'one')
        (self.root/'b.jpg').write_bytes(b'one')
        (self.root/'c.png').write_bytes(b'two')
        items, skipped = collect(self.root)
        self.assertEqual((len(items), skipped), (2,1))
        self.assertEqual(items[0].digest, hashlib.sha256(b'one').hexdigest())

    def test_empty_batch(self):
        with self.assertRaises(ValueError): collect(self.root)

    def test_unexpected_entry(self):
        (self.root/'malicious.exe').write_bytes(b'MZ')
        with self.assertRaises(ValueError): collect(self.root)

    def test_directory_disguised(self):
        (self.root/'fake.jpg').mkdir()
        with self.assertRaises(ValueError): collect(self.root)

    def test_entry_budget(self):
        for i in range(MAX_FILES+1): (self.root/f'{i}.jpg').write_bytes(b'x')
        with self.assertRaises(ValueError): collect(self.root)

    def test_oversized_file(self):
        with (self.root/'big.png').open('wb') as f: f.truncate(20*1024*1024+1)
        with self.assertRaises(ValueError): collect(self.root)

    def test_empty_file(self):
        (self.root/'empty.jpg').touch()
        with self.assertRaises(ValueError): collect(self.root)

    def test_hardlink_rejected(self):
        import os
        a=self.root/'a.jpg'; a.write_bytes(b'one')
        os.link(a,self.root/'b.jpg')
        with self.assertRaises(ValueError): collect(self.root)

    def test_bad_output(self):
        with self.assertRaises(ValueError): self.batch.add(photo(), b'MZ')
        self.assertEqual(self.batch.records, [])

    def test_bad_digest(self):
        with self.assertRaises(ValueError): self.batch.add(InputPhoto('a.jpg', '0'*64, b'one'), self.bmp)

    def test_duplicate_source_rejected(self):
        self.batch.add(photo(), self.bmp)
        with self.assertRaises(ValueError): self.batch.add(photo(), self.bmp)

    def test_duplicate_bmp(self):
        self.batch.add(photo(b'one'), self.bmp)
        self.batch.add(photo(b'two', 'b.jpg'), self.bmp)
        self.assertEqual(len(self.batch.images),1)
        self.assertEqual(len(self.batch.records),2)

    def test_publish_and_no_overwrite(self):
        self.batch.add(photo(), self.bmp)
        dest = self.batch.publish(self.root/'batches')
        record = json.loads((dest/'manifest.json').read_text())['records'][0]
        self.assertEqual(record['group'],'reference-unknown')
        self.assertEqual(record['label'],'positive')
        self.assertEqual(record['width'],2)
        self.assertEqual((dest/record['file']).read_bytes(), self.bmp)
        with self.assertRaises(FileExistsError): self.batch.publish(self.root/'batches')

    def test_publish_empty(self):
        with self.assertRaises(ValueError): self.batch.publish(self.root/'batches')
