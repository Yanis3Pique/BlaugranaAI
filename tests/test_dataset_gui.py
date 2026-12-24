import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from src.blaugrana import dataset as ds, dataset_review as rev, dataset_gui as gui
from src.blaugrana.security.canonical_bmp import encode_rgb24


class GuiTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.inbox=self.root/'inbox'; self.source=self.root/'source'; self.source.mkdir(); self.parent=self.root/'dataset'

    def sources(self,n):
        for i in range(n): (self.source/f'{i:03}.png').write_bytes(f'fixture-{i}'.encode())

    def batch(self,name,group='match-1',values=(1,),label='unlabelled',parent=None):
        b=ds.Batch('positive' if label=='unlabelled' else label,group,name)
        for i,v in enumerate(values):
            raw=f'{name}-{i}'.encode(); p=ds.InputPhoto(f'p{i}.png',hashlib.sha256(raw).hexdigest(),raw)
            b.add(p,encode_rgb24(2,1,bytes([v,0,0])*2))
        b.label=label
        for row in b.records: row['label']=label
        folder=b.publish(parent or self.root/'review'); return folder,rev.load_manifest(folder,(label,))

    def test_split_copies_17(self):
        self.sources(17); folders=gui.split_gallery(self.source,self.inbox,'match-2')
        self.assertEqual([len(list(f.iterdir())) for f in folders],[8,8,1]); self.assertEqual(len(list(self.source.iterdir())),17)

    def test_split_dedup(self):
        self.sources(2); (self.source/'dup.png').write_bytes((self.source/'000.png').read_bytes())
        self.assertEqual(len(list(gui.split_gallery(self.source,self.inbox,'match-2')[0].iterdir())),2)

    def test_bad_entry_no_copy(self):
        self.sources(2); (self.source/'bad.exe').write_bytes(b'x')
        with self.assertRaises(ValueError): gui.split_gallery(self.source,self.inbox,'match-2')
        self.assertFalse(list(self.inbox.iterdir()))

    def test_gallery_limit(self):
        self.sources(101)
        with self.assertRaises(ValueError): gui.split_gallery(self.source,self.inbox,'match-2')

    def test_byte_budget_rollback(self):
        self.sources(3)
        with patch.object(gui,'MAX_GALLERY_BYTES',12), self.assertRaises(ValueError): gui.split_gallery(self.source,self.inbox,'match-2')
        self.assertFalse(list(self.inbox.iterdir()))

    def test_preview_rgb_order(self):
        pixels=bytes([255,0,0,0,255,0,0,0,255,255,255,255]); bmp=encode_rgb24(2,2,pixels)
        self.assertEqual(gui.preview_ppm(bmp),b'P6\n2 2\n255\n'+pixels)

    def test_preview_bounds(self):
        bmp=encode_rgb24(20,10,b'\0'*600)
        self.assertEqual(gui.preview_ppm(bmp,10,10),b'P6\n10 5\n255\n'+b'\0'*150)
        with self.assertRaises(ValueError): gui.preview_ppm(bmp,99999,20)
        with self.assertRaises(ValueError): gui.preview_ppm(b'bad')

    def test_draft_roundtrip(self):
        folder,m=self.batch('review-1'); self.assertEqual(gui.load_draft(folder,m),{})
        gui.save_draft(folder,m,{1:'positive'}); self.assertEqual(gui.load_draft(folder,m),{1:'positive'})
        gui.save_draft(folder,m,{1:'skip'}); self.assertEqual(gui.load_draft(folder,m),{1:'skip'})

    def test_draft_reject_wrong_snapshot(self):
        folder,m=self.batch('review-1'); gui.save_draft(folder,m,{1:'positive'}); m['group']='different'
        with self.assertRaisesRegex(ValueError,'different review'): gui.load_draft(folder,m)

    def test_exact_duplicate_screening(self):
        self.batch('existing',label='positive',parent=self.parent); folder,m=self.batch('review-1')
        _,exact,_=gui.screen(folder,m,self.parent); self.assertIn(1,exact)

    def test_publish_resumes(self):
        folder,m=self.batch('review-1'); gui.publish(folder,m,self.parent,{1:'positive'})
        self.assertEqual(rev.audit(self.parent)['counts']['positive'],1)
        with self.assertRaisesRegex(ValueError,'No new'): gui.publish(folder,m,self.parent,{1:'positive'})

    def test_cross_group_blocks(self):
        self.batch('existing',group='other',values=(2,),label='positive',parent=self.parent); folder,m=self.batch('review-1')
        with self.assertRaisesRegex(ValueError,'cross-group'): gui.publish(folder,m,self.parent,{1:'positive'},True)
        self.assertEqual(rev.audit(self.parent)['records'],1)

    def test_conflicting_near_labels_block(self):
        folder,m=self.batch('review-1',values=(1,2))
        with self.assertRaisesRegex(ValueError,'conflicting'): gui.publish(folder,m,self.parent,{1:'positive',2:'negative'},True)
        self.assertEqual(rev.audit(self.parent)['records'],0)

    def test_same_group_near_requires_confirmation(self):
        folder,m=self.batch('review-1',values=(1,2))
        with self.assertRaisesRegex(ValueError,'confirmation'): gui.publish(folder,m,self.parent,{1:'positive',2:'positive'})
        gui.publish(folder,m,self.parent,{1:'positive',2:'positive'},True)
        self.assertEqual(rev.audit(self.parent)['records'],2)

    def test_gate(self):
        with patch.object(gui.policy,'LIVE_NETWORK_ENABLED',True),self.assertRaises(ValueError): gui.gate()
