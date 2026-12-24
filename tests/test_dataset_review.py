import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.blaugrana.dataset import Batch, InputPhoto
from src.blaugrana.dataset_review import audit, commit, load_manifest, parse_items, prepare, review_page, verified_image
from src.blaugrana.security.canonical_bmp import encode_rgb24


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.parent = self.root / 'batches'
        self.reviews = self.root / 'review'

    def make_batch(self, parent, name, label='positive', group='match-1', variants=(1,2), sources=None):
        b = Batch('positive' if label == 'unlabelled' else label, group, name)
        for i,v in enumerate(variants):
            raw = f'fixture-{v if sources is None else sources[i]}'.encode()
            photo = InputPhoto(f'photo-{i}.png', hashlib.sha256(raw).hexdigest(), raw)
            b.add(photo, encode_rgb24(2, 1, bytes([v,0,0])*2))
        if label == 'unlabelled':
            b.label = label
            for row in b.records:
                row['label'] = label
        return b.publish(parent)

    def mutate(self, folder, function):
        p = folder / 'manifest.json'
        m = json.loads(p.read_text()); function(m); p.write_text(json.dumps(m))

    def test_existing_phase5a_manifest(self):
        self.make_batch(self.parent,'original')
        r = audit(self.parent)
        self.assertEqual(r['counts'], {'positive':2,'negative':0})
        self.assertEqual(r['groups'], {'match-1':{'positive'}})

    def test_empty_audit(self):
        self.assertEqual(audit(self.parent)['records'],0)

    def test_review_not_training(self):
        self.make_batch(self.reviews,'review-1','unlabelled')
        self.assertEqual(audit(self.parent)['records'],0)
        with self.assertRaises(ValueError):
            audit(self.reviews)

    def test_mixed_labels_same_group(self):
        f = self.make_batch(self.reviews,'review-1','unlabelled')
        commit(f,self.parent,'match-1-p','positive',[1])
        commit(f,self.parent,'match-1-n','negative',[2])
        r=audit(self.parent)
        self.assertEqual(r['counts'],{'positive':1,'negative':1})
        self.assertEqual(r['groups'],{'match-1':{'positive','negative'}})

    def test_duplicate_source_conflicting_label(self):
        f=self.make_batch(self.reviews,'review-1','unlabelled')
        commit(f,self.parent,'p','positive',[1])
        with self.assertRaisesRegex(ValueError,'duplicate source'):
            commit(f,self.parent,'n','negative',[1])
        self.assertFalse((self.parent/'n').exists())

    def test_duplicate_bmp_new_source(self):
        self.make_batch(self.parent,'existing',variants=(1,),sources=(9,))
        f=self.make_batch(self.reviews,'review-1','unlabelled',variants=(1,))
        with self.assertRaisesRegex(ValueError,'duplicate reconstructed'):
            commit(f,self.parent,'new','positive',[1])

    def test_audit_cross_batch_source(self):
        self.make_batch(self.parent,'first',variants=(1,))
        self.make_batch(self.parent,'second','negative',group='match-2',variants=(2,),sources=(1,))
        with self.assertRaisesRegex(ValueError,'Duplicate source'):
            audit(self.parent)

    def test_audit_cross_batch_bmp(self):
        self.make_batch(self.parent,'first',variants=(1,))
        self.make_batch(self.parent,'second',group='match-2',variants=(1,),sources=(2,))
        with self.assertRaisesRegex(ValueError,'Duplicate canonical'):
            audit(self.parent)

    def test_audit_same_batch_pixel_duplicates_count_once(self):
        self.make_batch(self.parent,'first',variants=(1,1),sources=(1,2))
        r=audit(self.parent)
        self.assertEqual((r['records'],r['counts']['positive']),(2,1))

    def test_tampered_bmp(self):
        f=self.make_batch(self.parent,'first',variants=(1,))
        p=next(f.glob('*.bmp')); raw=bytearray(p.read_bytes()); raw[54]^=1; p.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'hash mismatch'):
            audit(self.parent)

    def test_invalid_manifest_path(self):
        f=self.make_batch(self.parent,'first',variants=(1,))
        self.mutate(f,lambda m:m['records'][0].update(file='../private.bmp'))
        with self.assertRaisesRegex(ValueError,'filename'):
            audit(self.parent)

    def test_manifest_dimension_mismatch(self):
        f=self.make_batch(self.parent,'first',variants=(1,))
        self.mutate(f,lambda m:m['records'][0].update(width=100))
        with self.assertRaisesRegex(ValueError,'dimension mismatch'):
            audit(self.parent)

    def test_manifest_duplicate_keys(self):
        f=self.make_batch(self.parent,'first',variants=(1,))
        p=f/'manifest.json'; p.write_text(p.read_text().replace('"schema_version": 1','"schema_version": 1, "schema_version": 1'))
        with self.assertRaisesRegex(ValueError,'Invalid manifest JSON'):
            audit(self.parent)

    def test_invalid_items(self):
        for v in ('','0','9','1,1','1, 2','1;2','1,','../1'):
            with self.subTest(v=v), self.assertRaises(ValueError):
                parse_items(v)
        self.assertEqual(parse_items('1,3,8'),[1,3,8])

    def test_item_out_of_range(self):
        f=self.make_batch(self.reviews,'review-1','unlabelled')
        with self.assertRaisesRegex(ValueError,'outside review'):
            commit(f,self.parent,'new','positive',[3])

    def test_no_overwrite(self):
        f=self.make_batch(self.reviews,'review-1','unlabelled')
        dest=commit(f,self.parent,'p','positive',[1]); before=(dest/'manifest.json').read_bytes()
        with self.assertRaisesRegex(ValueError,'already exists'):
            commit(f,self.parent,'p','negative',[2])
        self.assertEqual((dest/'manifest.json').read_bytes(),before)

    def test_review_page_safe_markup(self):
        f=self.make_batch(self.reviews,'review-1','unlabelled')
        self.mutate(f,lambda m:m['records'][0].update(source_filename='<img onerror=alert(1)>.png'))
        p=review_page(f); html=p.read_text(encoding='utf-8')
        self.assertNotIn('onerror',html); self.assertNotIn('<script',html)
        self.assertIn("default-src 'none'",html); self.assertIn('Photo 1',html)
        with self.assertRaises(FileExistsError):
            review_page(f)

    def test_prepare_uses_sanitizer_and_unlabelled(self):
        inbox=self.root/'inbox'; folder=inbox/'gallery-a'; folder.mkdir(parents=True)
        (folder/'image.png').write_bytes(b'synthetic bytes')
        def fake(photos,batch):
            self.assertEqual(len(photos),1)
            batch.add(photos[0],encode_rgb24(1,1,b'\x11\x22\x33'))
        with patch('src.blaugrana.security.dataset_ingest.sanitize_batch',side_effect=fake):
            f,p=prepare(inbox,self.reviews,'gallery-a','match-1')
        self.assertTrue(p.exists()); self.assertEqual(load_manifest(f,('unlabelled',))['label'],'unlabelled')
        self.assertEqual(audit(self.parent)['records'],0)

    def test_selection_rejected_before_publication(self):
        f=self.make_batch(self.reviews,'review-1','unlabelled',variants=(1,1),sources=(1,2))
        with self.assertRaisesRegex(ValueError,'duplicate reconstructed'):
            commit(f,self.parent,'new','positive',[1,2])
        self.assertFalse((self.parent/'new').exists())

if __name__ == '__main__':
    unittest.main()
